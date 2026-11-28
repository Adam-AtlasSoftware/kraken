//! Writing a project's byte patches into a copy of its binary.
//!
//! A patch names a virtual address, the bytes that were there (`original`) and the bytes to put
//! in their place (`replacement`). Exporting turns each address into a file offset through the
//! binary's own segments (ELF program headers, PE/Mach-O sections) and overwrites those bytes in
//! a fresh copy of the file; the original file is never touched. The recorded original bytes are
//! checked against the file before anything is written, so a patch that does not line up with the
//! file is refused rather than corrupting it.

use std::fmt;

use kraken_proto::PatchKind;
use object::read::{Object, ObjectSegment};

pub use crate::pefix::FixEvent;
use crate::pefix::{self, Changed};

/// Load base Ghidra and the native engine give a position-independent executable; tried when a
/// patch address does not sit at the file's own virtual addresses.
pub const PIE_BASE: u64 = 0x100000;
/// The native engine's load base for a position-independent 32-bit x86 executable.
pub const PIE_BASE_32: u64 = 0x10000;

/// A byte patch ready to write to a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePatch {
    /// Virtual address of the first patched byte, as the engine reports it.
    pub address: u64,
    /// The bytes expected at `address`; checked before the patch is applied.
    pub original: Vec<u8>,
    /// The bytes to write there. Always the same length as `original`.
    pub replacement: Vec<u8>,
}

/// Where a patch landed in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedPatch {
    /// The patched virtual address.
    pub address: u64,
    /// The file offset the address mapped to.
    pub file_offset: u64,
    /// Number of bytes written.
    pub len: usize,
}

/// Why a set of patches could not be written to a file.
#[derive(Debug)]
pub enum PatchError {
    /// The bytes are not an object file any segment mapping can be read from.
    NotAnObject(String),
    /// No load base lined every patch up with the file (unmapped address, or the bytes there did
    /// not match what the patch recorded).
    NoMapping(String),
    /// The patched PE file could not be fixed up to run as patched (see [`crate::pefix`]).
    Unfixable(String),
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PatchError::NotAnObject(m) => {
                write!(
                    f,
                    "the binary is not an object file patches can be mapped onto: {m}"
                )
            }
            PatchError::NoMapping(m) | PatchError::Unfixable(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for PatchError {}

/// A loadable segment of the file: its virtual address and the file bytes behind it.
struct Segment {
    vaddr: u64,
    file_off: u64,
    file_len: u64,
}

fn segments(image: &[u8]) -> Result<Vec<Segment>, PatchError> {
    let file = object::File::parse(image).map_err(|e| PatchError::NotAnObject(e.to_string()))?;
    let mut segs = Vec::new();
    for seg in file.segments() {
        let (file_off, file_len) = seg.file_range();
        if file_len > 0 {
            segs.push(Segment {
                vaddr: seg.address(),
                file_off,
                file_len,
            });
        }
    }
    Ok(segs)
}

/// The file offset a `[fv, fv+len)` run maps to, if one segment holds all of it on disk and the
/// bytes fit in `image`.
fn offset_of(segs: &[Segment], fv: u64, len: usize, image_len: usize) -> Option<u64> {
    let end = fv.checked_add(len as u64)?;
    for s in segs {
        let seg_end = s.vaddr.checked_add(s.file_len)?;
        if fv >= s.vaddr && end <= seg_end {
            let off = s.file_off.checked_add(fv - s.vaddr)?;
            if off.checked_add(len as u64)? <= image_len as u64 {
                return Some(off);
            }
        }
    }
    None
}

/// Resolves every patch to a file offset under load base `base`, checking the recorded original
/// bytes. `Ok` only when all patches map and match; otherwise a message about the first failure.
fn resolve(
    image: &[u8],
    segs: &[Segment],
    patches: &[FilePatch],
    base: u64,
) -> Result<Vec<AppliedPatch>, String> {
    let mut out = Vec::with_capacity(patches.len());
    for p in patches {
        let fv = p.address.checked_sub(base).ok_or_else(|| {
            format!(
                "address {:#x} is below the load base {:#x}",
                p.address, base
            )
        })?;
        let off = offset_of(segs, fv, p.replacement.len(), image.len()).ok_or_else(|| {
            format!(
                "address {:#x} is not in any part of the file that holds bytes",
                p.address
            )
        })?;
        let here = &image[off as usize..off as usize + p.original.len()];
        if here != p.original.as_slice() {
            return Err(format!(
                "the bytes at {:#x} are not what the patch recorded: expected {}, found {}",
                p.address,
                kraken_proto::hex_bytes(&p.original),
                kraken_proto::hex_bytes(here)
            ));
        }
        out.push(AppliedPatch {
            address: p.address,
            file_offset: off,
            len: p.replacement.len(),
        });
    }
    Ok(out)
}

/// Writes `patches` into a copy of `image` and returns the patched bytes with where each one
/// landed (ordered by address). The load base is found automatically: the file's own virtual
/// addresses first, then the engines' PIE bases.
pub fn patch_file_bytes(
    image: &[u8],
    patches: &[FilePatch],
) -> Result<(Vec<u8>, Vec<AppliedPatch>), PatchError> {
    patch_file_bytes_at(image, patches, None)
}

/// A patched copy of the project's binary and what went into it.
#[derive(Debug, Clone)]
pub struct Exported {
    /// The patched file.
    pub bytes: Vec<u8>,
    /// Where each patch landed, address patches by address, then offset patches.
    pub applied: Vec<AppliedPatch>,
    /// What the export changed besides the patches (PE relocation entries, section sizes, the
    /// signature) and what it noticed (Control Flow Guard); see [`crate::pefix`].
    pub fixes: Vec<FixEvent>,
}

/// Reads the project's `binary` and applies the project's byte patches for a program the engine
/// loaded at `engine_base`. The one path both `patch_export` and the patched emulator copy use:
/// errors are already protocol errors (`not_found` for an unreadable binary, `unsupported` for a
/// file that is not an object, `invalid_argument` for a patch that does not line up).
pub fn apply_project_patches(
    binary: &std::path::Path,
    patches: &[kraken_model::Patch],
    engine_base: u64,
) -> Result<(Vec<u8>, Vec<AppliedPatch>), kraken_proto::ProtoError> {
    export_project_patches(binary, patches, engine_base, false).map(|e| (e.bytes, e.applied))
}

/// [`apply_project_patches`] with the fix-ups it made. `truncate_signature` also cuts a PE
/// file's certificate table off the end of the file (its directory entry is always cleared), so
/// the file size changes: `patch_export` does, a patch file (which cannot shrink a file) does not.
pub fn export_project_patches(
    binary: &std::path::Path,
    patches: &[kraken_model::Patch],
    engine_base: u64,
    truncate_signature: bool,
) -> Result<Exported, kraken_proto::ProtoError> {
    let (image, mut out, applied) = write_project_patches(binary, patches, engine_base)?;
    let fixes = finish(&image, &mut out, &applied, truncate_signature)
        .map_err(|m| kraken_proto::ProtoError::new(kraken_proto::ErrorCode::InvalidArgument, m))?;
    Ok(Exported {
        bytes: out,
        applied,
        fixes,
    })
}

/// What `patch_lint` reports from the file: [`image_findings`] of an export of `patches`. A
/// patch that does not line up fails as the export does; a PE fix-up the export would refuse
/// is a finding (`export_refused`), so the other findings still show.
pub fn lint_project_patches(
    binary: &std::path::Path,
    patches: &[kraken_model::Patch],
    engine_base: u64,
) -> Result<Vec<ImageFinding>, kraken_proto::ProtoError> {
    let (image, mut out, applied) = write_project_patches(binary, patches, engine_base)?;
    Ok(match finish(&image, &mut out, &applied, false) {
        Ok(fixes) => image_findings(&image, &applied, &fixes),
        Err(why) => {
            let mut f = image_findings(&image, &applied, &[]);
            f.push(ImageFinding {
                kind: "export_refused",
                severity: "warning",
                address: None,
                message: why,
            });
            f
        }
    })
}

/// The project's binary and a copy with `patches` written into it, nothing fixed up yet.
type Written = (Vec<u8>, Vec<u8>, Vec<AppliedPatch>);

fn write_project_patches(
    binary: &std::path::Path,
    patches: &[kraken_model::Patch],
    engine_base: u64,
) -> Result<Written, kraken_proto::ProtoError> {
    use kraken_proto::{ErrorCode, ProtoError};
    let image = std::fs::read(binary).map_err(|e| {
        ProtoError::new(
            ErrorCode::NotFound,
            format!("cannot read the project's binary {}: {e}", binary.display()),
        )
    })?;
    if let Some(m) = patches.iter().find(|p| p.kind == PatchKind::Member) {
        return Err(ProtoError::new(
            ErrorCode::Unsupported,
            format!(
                "the patch at offset {:#x} of member {:?} belongs to a container; only a firmware \
                 rebuild can write it back",
                m.address, m.member
            ),
        ));
    }
    let file_patches: Vec<FilePatch> = patches
        .iter()
        .filter(|p| p.kind == PatchKind::Va)
        .map(|p| FilePatch {
            address: p.address,
            original: p.original.clone(),
            replacement: p.replacement.clone(),
        })
        .collect();
    let by_offset: Vec<&kraken_model::Patch> = patches
        .iter()
        .filter(|p| p.kind == PatchKind::Offset)
        .collect();
    let (mut out, mut applied) =
        write_patches(&image, &file_patches, Some(engine_base)).map_err(|e| match e {
            PatchError::NotAnObject(_) => ProtoError::new(ErrorCode::Unsupported, e.to_string()),
            _ => ProtoError::new(ErrorCode::InvalidArgument, e.to_string()),
        })?;
    // Checked against the unpatched file, so an offset patch cannot be fooled by an address one.
    let mut taken: Vec<(u64, u64)> = applied
        .iter()
        .map(|a| (a.file_offset, a.file_offset + a.len as u64))
        .collect();
    for p in by_offset {
        let start = p.address;
        let end = start.saturating_add(p.replacement.len() as u64);
        if end > image.len() as u64 {
            return Err(ProtoError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "the patch at file offset {start:#x}..{end:#x} is past the end of the \
                     {}-byte file",
                    image.len()
                ),
            ));
        }
        let here = &image[start as usize..end as usize];
        if here != p.original.as_slice() {
            return Err(ProtoError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "the bytes at file offset {start:#x} are not what the patch recorded: \
                     expected {}, found {}",
                    kraken_proto::hex_bytes(&p.original),
                    kraken_proto::hex_bytes(here)
                ),
            ));
        }
        if let Some((a, b)) = taken.iter().find(|(a, b)| *a < end && *b > start) {
            return Err(ProtoError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "the patch at file offset {start:#x}..{end:#x} overlaps another patch that \
                     lands on file bytes {a:#x}..{b:#x}; remove one of them"
                ),
            ));
        }
        taken.push((start, end));
        out[start as usize..end as usize].copy_from_slice(&p.replacement);
        applied.push(AppliedPatch {
            address: start,
            file_offset: start,
            len: p.replacement.len(),
        });
    }
    Ok((image, out, applied))
}

/// The format-specific work after the patches are written: for a PE file the fix-ups of
/// [`crate::pefix`], the signature and the checksum. Nothing for an unpatched copy.
fn finish(
    image: &[u8],
    out: &mut Vec<u8>,
    applied: &[AppliedPatch],
    truncate_signature: bool,
) -> Result<Vec<FixEvent>, String> {
    if applied.is_empty() || pe_headers(out).is_none() {
        return Ok(Vec::new());
    }
    let changed: Vec<Changed> = applied
        .iter()
        .map(|a| Changed {
            offset: a.file_offset,
            len: a.len as u64,
            address: a.address,
        })
        .collect();
    let mut fixes = pefix::fix_up(image, out, &changed).map_err(|e| e.0)?;
    fixes.extend(pefix::cfg_findings(image, out, &changed));
    if pefix::strip_signature(out, truncate_signature) {
        fixes.push(FixEvent {
            kind: "signature_removed",
            address: None,
            message: "the file was signed (Authenticode); any patch breaks the signature, so the \
                      certificate table is dropped and the copy is unsigned. Sign it again if it \
                      has to be signed"
                .into(),
        });
    }
    if let Some(h) = pe_headers(out) {
        let sum = pe_checksum_of(out, h.checksum_off);
        out[h.checksum_off..h.checksum_off + 4].copy_from_slice(&sum.to_le_bytes());
    }
    Ok(fixes)
}

/// The file offset a patch lands on when `image` is patched at `engine_base`, whichever kind it
/// is; `None` when a virtual address does not map (or the file is not an object).
pub fn file_range_of(
    image: &[u8],
    p: &kraken_model::Patch,
    engine_base: u64,
) -> Option<std::ops::Range<u64>> {
    let len = p.replacement.len() as u64;
    match p.kind {
        PatchKind::Offset => Some(p.address..p.address.saturating_add(len)),
        PatchKind::Member => None,
        PatchKind::Va => {
            let one = FilePatch {
                address: p.address,
                original: Vec::new(),
                replacement: p.replacement.clone(),
            };
            let segs = segments(image).ok()?;
            let lowest = segs.iter().map(|s| s.vaddr).min().unwrap_or(0);
            let shift = engine_base.checked_sub(lowest);
            [shift, Some(0), Some(PIE_BASE_32), Some(PIE_BASE)]
                .into_iter()
                .flatten()
                .find_map(|base| {
                    let fv = one.address.checked_sub(base)?;
                    let off = offset_of(&segs, fv, one.replacement.len(), image.len())?;
                    Some(off..off + len)
                })
        }
    }
}

/// [`patch_file_bytes`] for a program the engine reports loaded at `engine_base` (its image
/// base): the shift from the file's lowest loaded address to it is tried first. A PE file gets
/// the fix-ups an export makes (relocations, section sizes, signature, checksum).
pub fn patch_file_bytes_at(
    image: &[u8],
    patches: &[FilePatch],
    engine_base: Option<u64>,
) -> Result<(Vec<u8>, Vec<AppliedPatch>), PatchError> {
    let (mut out, applied) = write_patches(image, patches, engine_base)?;
    finish(image, &mut out, &applied, false).map_err(PatchError::Unfixable)?;
    Ok((out, applied))
}

/// Writes `patches` into a copy of `image`, nothing else.
fn write_patches(
    image: &[u8],
    patches: &[FilePatch],
    engine_base: Option<u64>,
) -> Result<(Vec<u8>, Vec<AppliedPatch>), PatchError> {
    if patches.is_empty() {
        return Ok((image.to_vec(), Vec::new()));
    }
    let segs = segments(image)?;

    // The shift the engine reports, then the file's own addresses (base 0), then the engines'
    // usual PIE bases. The recorded original bytes have to match under the chosen base, which
    // rejects a wrong one.
    let lowest = segs.iter().map(|s| s.vaddr).min().unwrap_or(0);
    let mut bases: Vec<u64> = engine_base
        .and_then(|b| b.checked_sub(lowest))
        .into_iter()
        .collect();
    for b in [0, PIE_BASE_32, PIE_BASE] {
        if !bases.contains(&b) {
            bases.push(b);
        }
    }
    let mut first_err = None;
    let mut applied = None;
    for base in bases {
        match resolve(image, &segs, patches, base) {
            Ok(a) => {
                applied = Some(a);
                break;
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    let mut applied = applied.ok_or_else(|| {
        PatchError::NoMapping(first_err.unwrap_or_else(|| "no patch could be mapped".into()))
    })?;

    let mut out = image.to_vec();
    for (p, a) in patches.iter().zip(&applied) {
        let off = a.file_offset as usize;
        out[off..off + p.replacement.len()].copy_from_slice(&p.replacement);
    }
    applied.sort_by_key(|a| a.address);
    Ok((out, applied))
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Where a PE file keeps its checksum.
struct PeHeaders {
    /// File offset of the optional header's `CheckSum` field.
    checksum_off: usize,
}

fn pe_headers(image: &[u8]) -> Option<PeHeaders> {
    if image.get(..2)? != b"MZ" {
        return None;
    }
    let nt = le32(image, 0x3c)? as usize;
    if image.get(nt..nt + 4)? != b"PE\0\0" {
        return None;
    }
    let opt = nt + 24;
    match le16(image, opt)? {
        0x10b | 0x20b => {}
        _ => return None,
    }
    Some(PeHeaders {
        checksum_off: opt + 64,
    })
}

/// The PE checksum of `image` as the Windows loader computes it: the 16-bit words summed with
/// the carry folded back in, the `CheckSum` field counted as zero, plus the file length.
fn pe_checksum_of(image: &[u8], checksum_off: usize) -> u32 {
    let mut sum: u64 = 0;
    for (i, chunk) in image.chunks(2).enumerate() {
        let at = i * 2;
        if (checksum_off..checksum_off + 4).contains(&at) {
            continue;
        }
        let word = u64::from(chunk[0]) | chunk.get(1).map_or(0, |&b| u64::from(b) << 8);
        sum += word;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum + image.len() as u64) as u32
}

/// The checksum a PE file should carry, or `None` when `image` is not a PE file.
pub fn pe_checksum(image: &[u8]) -> Option<u32> {
    pe_headers(image).map(|h| pe_checksum_of(image, h.checksum_off))
}

/// File offsets of a PE file's `CheckSum` field, which an export recomputes.
pub fn pe_checksum_field(image: &[u8]) -> Option<std::ops::Range<usize>> {
    pe_headers(image)
        .map(|h| h.checksum_off..h.checksum_off + 4)
        .filter(|r| r.end <= image.len())
}

/// What a lint of the patched file found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageFinding {
    /// `relocation`, `relocation_added`, `section_grown`, `cfg`, `pe_checksum` or `signature`.
    pub kind: &'static str,
    /// `warning` (the patch may not do what was meant, or something is lost) or `info` (the
    /// export takes care of it).
    pub severity: &'static str,
    /// The patch (its address) the finding is about, when it is about one.
    pub address: Option<u64>,
    /// Plain-language description.
    pub message: String,
}

/// File ranges an ELF loader rewrites at load time (dynamic relocations), as (file offset,
/// length, what it is). PE base relocations are handled by [`crate::pefix`].
fn elf_relocation_slots(image: &[u8]) -> Vec<(u64, u64, String)> {
    let mut out = Vec::new();
    let (Ok(file), Ok(segs)) = (object::File::parse(image), segments(image)) else {
        return out;
    };
    if !matches!(file.format(), object::BinaryFormat::Elf) {
        return out;
    }
    let word = if file.is_64() { 8 } else { 4 };
    for (vaddr, rel) in file.dynamic_relocations().into_iter().flatten() {
        let len = match rel.size() {
            0 => word,
            bits => u64::from(bits) / 8,
        };
        if let Some(at) = offset_of(&segs, vaddr, len as usize, image.len()) {
            out.push((at, len, format!("a dynamic relocation at {vaddr:#x}")));
        }
    }
    out
}

/// What the patches `applied` to `image` run into, from the bytes alone: for an ELF file
/// patches over a dynamic relocation; for a PE file what the export fixes up (`fixes`, from
/// [`export_project_patches`]: relocation entries, grown sections, Control Flow Guard, the
/// signature) and the checksum.
pub fn image_findings(
    image: &[u8],
    applied: &[AppliedPatch],
    fixes: &[FixEvent],
) -> Vec<ImageFinding> {
    let mut out = Vec::new();
    let slots = elf_relocation_slots(image);
    for a in applied {
        let (lo, hi) = (a.file_offset, a.file_offset + a.len as u64);
        for (at, len, what) in &slots {
            if lo < at + len && *at < hi {
                out.push(ImageFinding {
                    kind: "relocation",
                    severity: "warning",
                    address: Some(a.address),
                    message: format!(
                        "the patch at {:#x} overlaps {what}: the loader overwrites those bytes \
                         at start-up, so the patch will not take effect there",
                        a.address
                    ),
                });
                break;
            }
        }
    }
    for f in fixes {
        let (kind, severity) = match f.kind {
            "relocation_disabled" => ("relocation", "warning"),
            "relocation_kept" => ("relocation", "info"),
            "relocation_added" => ("relocation_added", "info"),
            "section_grown" => ("section_grown", "info"),
            "cfg" => ("cfg", "warning"),
            "signature_removed" => ("signature", "warning"),
            _ => continue,
        };
        out.push(ImageFinding {
            kind,
            severity,
            address: f.address,
            message: f.message.clone(),
        });
    }
    if let Some(h) = pe_headers(image)
        && !applied.is_empty()
        && let Some(stored) = le32(image, h.checksum_off).filter(|&c| c != 0)
    {
        let right = pe_checksum_of(image, h.checksum_off);
        out.push(ImageFinding {
            kind: "pe_checksum",
            severity: "info",
            address: None,
            message: if stored == right {
                format!(
                    "the PE checksum ({stored:#x}) is set and goes stale with any patch; \
                     patch_export recomputes it"
                )
            } else {
                format!(
                    "the PE checksum field ({stored:#x}) is set but already wrong \
                     (expected {right:#x}); patch_export writes the right one"
                )
            },
        });
    }
    out
}

/// The reverse of the export mapping: file offsets to the addresses the engine shows them at.
/// Used to bring patches from a patch file (which speaks in file offsets) into the project.
pub struct OffsetMap {
    segs: Vec<Segment>,
    shift: u64,
}

impl OffsetMap {
    /// Reads the segments of `image`; `engine_base` is the program's load base in the engine.
    pub fn new(image: &[u8], engine_base: u64) -> Result<OffsetMap, PatchError> {
        let segs = segments(image)?;
        let lowest = segs.iter().map(|s| s.vaddr).min().unwrap_or(0);
        let shift = engine_base.saturating_sub(lowest);
        Ok(OffsetMap { segs, shift })
    }

    /// The address of file offset `offset` and how many of the next `len` bytes lie in the same
    /// loaded segment (at least one), or `None` when the offset is not loaded memory.
    pub fn address(&self, offset: u64, len: u64) -> Option<(u64, u64)> {
        for s in &self.segs {
            let end = s.file_off.checked_add(s.file_len)?;
            if offset >= s.file_off && offset < end {
                let within = offset - s.file_off;
                let addr = s.vaddr.checked_add(within)?.checked_add(self.shift)?;
                return Some((addr, len.min(end - offset)));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus_pe(name: &str) -> Vec<u8> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/pe/bin")
            .join(name);
        std::fs::read(p).expect("corpus binary")
    }

    #[test]
    fn the_pe_checksum_matches_the_linkers_value_and_is_recomputed_on_export() {
        // Values from an independent implementation (the linker's own field, which agrees).
        let dll = corpus_pe("win_dll-x64-O0.dll");
        assert_eq!(pe_checksum(&dll), Some(0x12eb2));
        assert_eq!(pe_checksum(&corpus_pe("win_dll-x86-O0.dll")), Some(0x1297f));
        assert_eq!(
            pe_checksum(&corpus_pe("switch_vm-x64-O0.exe")),
            Some(0x1f087)
        );

        // Patching a code byte makes the stored value stale; export fixes it.
        let off = 0x400usize;
        let patch = FilePatch {
            address: 0x2ca150000 + 0x1000,
            original: dll[off..off + 1].to_vec(),
            replacement: vec![dll[off] ^ 0xff],
        };
        let (out, _) = patch_file_bytes(&dll, &[patch]).expect("patched");
        let h = pe_headers(&out).expect("pe");
        let stored = le32(&out, h.checksum_off).expect("field");
        assert_eq!(Some(stored), pe_checksum(&out));
        assert_ne!(stored, 0x12eb2, "the sum changed with the byte");
    }

    /// Writes `bytes` at file offset `off` and returns what the lint of that patch says.
    fn lint_one(image: &[u8], address: u64, off: u64, bytes: &[u8]) -> Vec<ImageFinding> {
        let a = AppliedPatch {
            address,
            file_offset: off,
            len: bytes.len(),
        };
        let mut out = image.to_vec();
        out[off as usize..off as usize + bytes.len()].copy_from_slice(bytes);
        let fixes = finish(image, &mut out, &[a], false).expect("fixed up");
        image_findings(image, &[a], &fixes)
    }

    #[test]
    fn a_patch_on_a_base_relocation_slot_is_flagged_and_a_clean_one_is_not() {
        let dll = corpus_pe("win_dll-x64-O0.dll");
        let f = lint_one(&dll, 0x2ca153010, 0x1a10, &[1, 2, 3, 4]);
        let rel: Vec<_> = f.iter().filter(|f| f.kind == "relocation").collect();
        assert_eq!(rel.len(), 1, "{f:?}");
        assert_eq!(rel[0].severity, "warning");
        assert!(rel[0].message.contains("0x2ca153010"), "{f:?}");
        assert!(rel[0].message.contains("turns that entry off"), "{f:?}");
        assert!(f.iter().any(|f| f.kind == "pe_checksum"), "{f:?}");
        assert!(!f.iter().any(|f| f.kind == "signature"), "{f:?}");

        // An address of the image over the slot keeps the entry, and says so.
        let mut addr = dll[0x1a10..0x1a18].to_vec();
        addr[0] = addr[0].wrapping_add(8);
        let f = lint_one(&dll, 0x2ca153010, 0x1a10, &addr);
        let rel: Vec<_> = f.iter().filter(|f| f.kind == "relocation").collect();
        assert_eq!(rel.len(), 1, "{f:?}");
        assert_eq!(rel[0].severity, "info", "{f:?}");

        let f = lint_one(&dll, 0x2ca151000, 0x400, &[0x90, 0x90]);
        assert!(!f.iter().any(|f| f.kind == "relocation"), "{f:?}");
        assert!(
            lint_one(&dll, 0, 0x1a0e, &[0, 0])
                .iter()
                .all(|f| f.kind != "relocation")
        );
    }

    #[test]
    fn the_export_turns_off_the_entry_under_a_patched_slot() {
        let dll = corpus_pe("win_dll-x64-O0.dll");
        let before = crate::pefix::relocation_slots(&dll).len();
        let patch = FilePatch {
            address: 0x2ca153010,
            original: dll[0x1a10..0x1a14].to_vec(),
            replacement: vec![1, 2, 3, 4],
        };
        let (out, _) = patch_file_bytes(&dll, &[patch]).expect("patched");
        let after = crate::pefix::relocation_slots(&out);
        assert_eq!(after.len(), before - 1);
        assert!(after.iter().all(|s| s.0 != 0x1a10));
        assert_eq!(
            pe_checksum(&out),
            le32(&out, pe_headers(&out).expect("pe").checksum_off)
        );
    }

    #[test]
    fn an_elf_dynamic_relocation_slot_is_flagged() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/bin/stripped_calc-O0");
        let elf = std::fs::read(p).expect("corpus binary");
        // R_X86_64_RELATIVE at 0x3da0 (file offset 0x2da0) and a GLOB_DAT at 0x3fb8 (0x2fb8).
        for (off, flagged) in [
            (0x2da0u64, true),
            (0x2da4, true),
            (0x2fb8, true),
            (0x2da8, true),
            (0x1446, false),
        ] {
            let a = AppliedPatch {
                address: off + 0x400000,
                file_offset: off,
                len: 4,
            };
            let hit = image_findings(&elf, &[a], &[])
                .iter()
                .any(|f| f.kind == "relocation");
            assert_eq!(hit, flagged, "offset {off:#x}");
        }
        // Just before the first slot of the table (0x2d98 is the previous 8-byte slot, 0x2d9c its
        // upper half), so 0x2d98..0x2d9c is covered too, but the bytes before it are not.
        let before = AppliedPatch {
            address: 0,
            file_offset: 0x2d88,
            len: 4,
        };
        assert!(
            image_findings(&elf, &[before], &[])
                .iter()
                .all(|f| f.kind != "relocation")
        );
    }

    #[test]
    fn an_authenticode_directory_is_reported() {
        let mut dll = corpus_pe("win_dll-x64-O0.dll");
        let h = pefix::PeInfo::parse(&dll).expect("pe");
        let at = h.dirs_off + 4 * 8;
        dll[at..at + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        dll[at + 4..at + 8].copy_from_slice(&0x200u32.to_le_bytes());
        let f = lint_one(&dll, 0x2ca151000, 0x400, &[0x90]);
        assert!(f.iter().any(|f| f.kind == "signature"), "{f:?}");
    }

    // A tiny ET_EXEC ELF64 with one PT_LOAD at vaddr 0x400000 covering the whole file.
    fn elf_exec() -> Vec<u8> {
        let mut e = vec![0u8; 0x200];
        e[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        e[4] = 2; // ELFCLASS64
        e[5] = 1; // little-endian
        e[6] = 1; // version
        let put16 =
            |e: &mut [u8], off: usize, v: u16| e[off..off + 2].copy_from_slice(&v.to_le_bytes());
        let put32 =
            |e: &mut [u8], off: usize, v: u32| e[off..off + 4].copy_from_slice(&v.to_le_bytes());
        let put64 =
            |e: &mut [u8], off: usize, v: u64| e[off..off + 8].copy_from_slice(&v.to_le_bytes());
        put16(&mut e, 16, 2); // e_type = ET_EXEC
        put16(&mut e, 18, 0x3e); // e_machine = x86-64
        put32(&mut e, 20, 1); // e_version
        put64(&mut e, 32, 0x40); // e_phoff
        put16(&mut e, 52, 64); // e_ehsize
        put16(&mut e, 54, 56); // e_phentsize
        put16(&mut e, 56, 1); // e_phnum
        // One program header at 0x40.
        let ph = 0x40;
        put32(&mut e, ph, 1); // PT_LOAD
        put32(&mut e, ph + 4, 5); // flags r-x
        put64(&mut e, ph + 8, 0); // p_offset
        put64(&mut e, ph + 16, 0x400000); // p_vaddr
        put64(&mut e, ph + 24, 0x400000); // p_paddr
        put64(&mut e, ph + 32, 0x200); // p_filesz
        put64(&mut e, ph + 40, 0x200); // p_memsz
        // Some code bytes to patch at offset 0x100 (vaddr 0x400100).
        e[0x100..0x104].copy_from_slice(&[0x74, 0x10, 0x90, 0x90]);
        e
    }

    /// [`elf_exec`] as a position-independent file: ET_DYN loaded at vaddr 0.
    fn elf_pie() -> Vec<u8> {
        let mut e = elf_exec();
        e[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        e[0x40 + 16..0x40 + 24].copy_from_slice(&0u64.to_le_bytes()); // p_vaddr
        e[0x40 + 24..0x40 + 32].copy_from_slice(&0u64.to_le_bytes()); // p_paddr
        e
    }

    #[test]
    fn a_pie_maps_at_either_engine_base_or_the_one_reported() {
        let image = elf_pie();
        for base in [PIE_BASE_32, PIE_BASE, 0x5555_0000] {
            let patches = vec![FilePatch {
                address: base + 0x100,
                original: vec![0x74, 0x10],
                replacement: vec![0xeb, 0x10],
            }];
            let hint = (base == 0x5555_0000).then_some(base);
            let (out, applied) = patch_file_bytes_at(&image, &patches, hint)
                .unwrap_or_else(|e| panic!("{base:#x}: {e}"));
            assert_eq!(applied[0].file_offset, 0x100, "{base:#x}");
            assert_eq!(&out[0x100..0x102], &[0xeb, 0x10]);
        }
        // An unusual base needs the hint.
        let far = vec![FilePatch {
            address: 0x5555_0100,
            original: vec![0x74, 0x10],
            replacement: vec![0xeb, 0x10],
        }];
        assert!(patch_file_bytes(&image, &far).is_err());
    }

    #[test]
    fn maps_address_to_offset_and_writes() {
        let image = elf_exec();
        let patches = vec![FilePatch {
            address: 0x400100,
            original: vec![0x74, 0x10],
            replacement: vec![0xeb, 0x10],
        }];
        let (out, applied) = patch_file_bytes(&image, &patches).expect("apply");
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].file_offset, 0x100);
        assert_eq!(&out[0x100..0x104], &[0xeb, 0x10, 0x90, 0x90]);
        // The original file is untouched.
        assert_eq!(&image[0x100..0x102], &[0x74, 0x10]);
    }

    #[test]
    fn wrong_original_is_refused() {
        let image = elf_exec();
        let patches = vec![FilePatch {
            address: 0x400100,
            original: vec![0x00, 0x00], // not what is there
            replacement: vec![0xeb, 0x10],
        }];
        let err = patch_file_bytes(&image, &patches).expect_err("mismatch");
        assert!(matches!(err, PatchError::NoMapping(_)), "{err}");
    }

    #[test]
    fn unmapped_address_is_refused() {
        let image = elf_exec();
        let patches = vec![FilePatch {
            address: 0x900000,
            original: vec![0x00],
            replacement: vec![0x01],
        }];
        let err = patch_file_bytes(&image, &patches).expect_err("unmapped");
        assert!(matches!(err, PatchError::NoMapping(_)), "{err}");
    }

    #[test]
    fn pie_base_fallback() {
        // Same file read as if the engine loaded it at the PIE base: the patch address carries
        // the 0x10000 base on top of the file's own 0x400100.
        let image = elf_exec();
        let patches = vec![FilePatch {
            address: 0x400100 + PIE_BASE_32,
            original: vec![0x74, 0x10],
            replacement: vec![0x90, 0x90],
        }];
        let (out, applied) = patch_file_bytes(&image, &patches).expect("apply at pie base");
        assert_eq!(applied[0].file_offset, 0x100);
        assert_eq!(&out[0x100..0x102], &[0x90, 0x90]);
    }

    #[test]
    fn empty_is_a_plain_copy() {
        let image = elf_exec();
        let (out, applied) = patch_file_bytes(&image, &[]).expect("copy");
        assert_eq!(out, image);
        assert!(applied.is_empty());
    }

    #[test]
    fn not_an_object_is_reported() {
        let err = patch_file_bytes(
            b"not an elf at all",
            &[FilePatch {
                address: 0,
                original: vec![0],
                replacement: vec![1],
            }],
        )
        .expect_err("garbage");
        assert!(matches!(err, PatchError::NotAnObject(_)), "{err}");
    }
}

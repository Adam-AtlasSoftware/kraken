//! What a patch export changes in a PE file besides the patched bytes themselves.
//!
//! Writing new bytes into a PE image is not always enough for Windows to run them as meant:
//!
//! - **Base relocations.** A slot listed in the relocation table gets the load offset added
//!   when the image is not at its preferred base (always under ASLR for a DLL that collides,
//!   often for a program). A patch over such a slot whose new bytes are not an address would be
//!   corrupted, so its entry is turned off (`IMAGE_REL_BASED_ABSOLUTE`); a slot that still holds
//!   an address in the image keeps its entry. New code that carries an absolute address of the
//!   image (32-bit x86 `mov eax, [g]`, `push offset s`; x86-64 `mov rax, imm64`) needs an entry
//!   the table does not have: one is added in a free entry of the same page's block, or in a new
//!   block in the table's free room.
//! - **Section sizes.** Bytes written past a section's `VirtualSize` (into the padding of its
//!   raw data, where code caves go) are not loaded unless the section grows to cover them.
//! - **Authenticode.** Any patch invalidates the signature; the certificate table is dropped.
//! - **Control Flow Guard.** A pointer to code that the image's CFG table does not list fails a
//!   guarded indirect call; [`cfg_findings`] says so (nothing is changed).
//!
//! The checksum is recomputed by the caller after all of this.

use std::collections::BTreeSet;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const DIR_SECURITY: usize = 4;
const DIR_BASERELOC: usize = 5;
const DIR_LOAD_CONFIG: usize = 10;
const DLL_DYNAMIC_BASE: u16 = 0x0040;
const DLL_GUARD_CF: u16 = 0x4000;
const REL_HIGHLOW: u16 = 3;
const REL_DIR64: u16 = 10;

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    if let Some(s) = b.get_mut(at..at + 2) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    if let Some(s) = b.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// One entry of the section table.
#[derive(Debug, Clone)]
pub struct Section {
    /// The name, up to 8 bytes.
    pub name: String,
    /// File offset of its 40-byte header.
    pub header_off: usize,
    /// RVA where it is loaded.
    pub va: u32,
    /// `VirtualSize`.
    pub vsize: u32,
    /// `PointerToRawData`.
    pub raw_off: u32,
    /// `SizeOfRawData`.
    pub raw_size: u32,
    /// `Characteristics`.
    pub flags: u32,
}

impl Section {
    /// True for a section the loader maps executable.
    pub fn executable(&self) -> bool {
        self.flags & IMAGE_SCN_MEM_EXECUTE != 0
    }
}

/// The parts of a PE file's headers the export and the lint use.
#[derive(Debug, Clone)]
pub struct PeInfo {
    /// `Machine` of the file header (0x14c x86, 0x8664 x86-64, ...).
    pub machine: u16,
    /// PE32+.
    pub is64: bool,
    /// Preferred load address.
    pub image_base: u64,
    /// `SizeOfImage`.
    pub size_of_image: u32,
    /// `SectionAlignment`.
    pub section_alignment: u32,
    /// `DllCharacteristics`.
    pub dll_characteristics: u16,
    /// File offset of the data directory table and its entry count.
    pub dirs_off: usize,
    /// Entries in it (at most 16).
    pub dirs: usize,
    /// The section table, in file order.
    pub sections: Vec<Section>,
}

impl PeInfo {
    /// Reads the headers, or `None` when `image` is not a PE file.
    pub fn parse(image: &[u8]) -> Option<PeInfo> {
        if image.get(..2)? != b"MZ" {
            return None;
        }
        let nt = le32(image, 0x3c)? as usize;
        if image.get(nt..nt + 4)? != b"PE\0\0" {
            return None;
        }
        let machine = le16(image, nt + 4)?;
        let count = le16(image, nt + 6)? as usize;
        let opt_size = le16(image, nt + 20)? as usize;
        let opt = nt + 24;
        let is64 = match le16(image, opt)? {
            0x10b => false,
            0x20b => true,
            _ => return None,
        };
        let image_base = if is64 {
            le64(image, opt + 24)?
        } else {
            u64::from(le32(image, opt + 28)?)
        };
        let dirs_off = opt + if is64 { 112 } else { 96 };
        let dirs = (le32(image, dirs_off - 4)? as usize).min(16);
        let mut sections = Vec::with_capacity(count.min(96));
        for i in 0..count.min(96) {
            let at = opt + opt_size + i * 40;
            let raw_name = image.get(at..at + 8)?;
            let end = raw_name.iter().position(|b| *b == 0).unwrap_or(8);
            sections.push(Section {
                name: String::from_utf8_lossy(&raw_name[..end]).into_owned(),
                header_off: at,
                vsize: le32(image, at + 8)?,
                va: le32(image, at + 12)?,
                raw_size: le32(image, at + 16)?,
                raw_off: le32(image, at + 20)?,
                flags: le32(image, at + 36)?,
            });
        }
        Some(PeInfo {
            machine,
            is64,
            image_base,
            size_of_image: le32(image, opt + 56)?,
            section_alignment: le32(image, opt + 32)?,
            dll_characteristics: le16(image, opt + 70)?,
            dirs_off,
            dirs,
            sections,
        })
    }

    /// Data directory `index` as (RVA or file offset, size), when it is set.
    pub fn dir(&self, image: &[u8], index: usize) -> Option<(u32, u32)> {
        if index >= self.dirs {
            return None;
        }
        let at = self.dirs_off + index * 8;
        Some((le32(image, at)?, le32(image, at + 4)?)).filter(|&(a, s)| a != 0 && s != 0)
    }

    /// The file offset of `rva`, when a section holds it on disk.
    pub fn rva_to_offset(&self, rva: u32) -> Option<u32> {
        self.sections.iter().find_map(|s| {
            (rva >= s.va && rva - s.va < s.raw_size).then(|| s.raw_off.saturating_add(rva - s.va))
        })
    }

    /// The section whose raw data holds file offset `off`, and the offset within it.
    pub fn section_of_offset(&self, off: u64) -> Option<(usize, u32)> {
        self.sections.iter().enumerate().find_map(|(i, s)| {
            let start = u64::from(s.raw_off);
            (s.raw_size > 0 && off >= start && off < start + u64::from(s.raw_size))
                .then(|| (i, (off - start) as u32))
        })
    }

    /// The RVA a file offset is loaded at (by raw data, so also the padding past `VirtualSize`).
    pub fn offset_to_rva(&self, off: u64) -> Option<u32> {
        let (i, within) = self.section_of_offset(off)?;
        self.sections[i].va.checked_add(within)
    }

    /// Where the next section after `i` starts in memory (or the end of the image).
    pub fn room_end(&self, i: usize) -> u32 {
        let me = self.sections[i].va;
        self.sections
            .iter()
            .map(|s| s.va)
            .filter(|&va| va > me)
            .min()
            .unwrap_or(self.size_of_image)
    }

    fn holds_address(&self, v: u64) -> bool {
        v >= self.image_base && v < self.image_base + u64::from(self.size_of_image)
    }

    /// True when the file asks for Control Flow Guard checks.
    pub fn guard_cf(&self) -> bool {
        self.dll_characteristics & DLL_GUARD_CF != 0
    }

    fn relocatable(&self) -> bool {
        self.dll_characteristics & DLL_DYNAMIC_BASE != 0
    }

    fn executable_rva(&self, rva: u32) -> bool {
        self.sections
            .iter()
            .any(|s| s.executable() && rva >= s.va && rva - s.va < s.vsize.max(s.raw_size))
    }
}

/// A range of the file the patches changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Changed {
    /// File offset of the first byte.
    pub offset: u64,
    /// Number of bytes.
    pub len: u64,
    /// The address the patch was given at (the file offset for an offset patch).
    pub address: u64,
}

/// Something the export changed or noticed, for the export's answer and for `patch_lint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixEvent {
    /// `relocation_disabled`, `relocation_kept`, `relocation_added`, `section_grown`,
    /// `signature_removed` or `cfg`.
    pub kind: &'static str,
    /// The patch it is about (its address), when it is about one.
    pub address: Option<u64>,
    /// Plain-language description.
    pub message: String,
}

/// Why the export cannot write a working file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixError(pub String);

/// The relocation entries of the table: (file offset of the entry, type, slot RVA, page RVA).
fn reloc_entries(info: &PeInfo, image: &[u8]) -> Vec<(usize, u16, u32, u32)> {
    let mut out = Vec::new();
    let Some((rva, size)) = info.dir(image, DIR_BASERELOC) else {
        return out;
    };
    let Some(start) = info.rva_to_offset(rva) else {
        return out;
    };
    let start = start as usize;
    let end = start.saturating_add(size as usize).min(image.len());
    let mut at = start;
    while at + 8 <= end {
        let (Some(page), Some(block)) = (le32(image, at), le32(image, at + 4)) else {
            break;
        };
        let block = block as usize;
        if block < 8 || at + block > end {
            break;
        }
        let mut e = at + 8;
        while e + 2 <= at + block {
            if let Some(v) = le16(image, e) {
                out.push((e, v >> 12, page.wrapping_add(u32::from(v & 0xfff)), page));
            }
            e += 2;
        }
        at += block;
    }
    out
}

/// The slots of the relocation table, as (file offset, length, RVA), for the lint.
pub fn relocation_slots(image: &[u8]) -> Vec<(u64, u64, u32)> {
    let Some(info) = PeInfo::parse(image) else {
        return Vec::new();
    };
    reloc_entries(&info, image)
        .into_iter()
        .filter_map(|(_, typ, slot, _)| {
            let len = match typ {
                REL_HIGHLOW => 4,
                REL_DIR64 => 8,
                1 | 2 => 2,
                _ => return None,
            };
            Some((u64::from(info.rva_to_offset(slot)?), len, slot))
        })
        .collect()
}

fn covered(changed: &[Changed], lo: u64, hi: u64) -> bool {
    // True when every byte of lo..hi lies in some changed range.
    let mut at = lo;
    while at < hi {
        match changed
            .iter()
            .find(|c| c.offset <= at && at < c.offset + c.len)
        {
            Some(c) => at = c.offset + c.len,
            None => return false,
        }
    }
    true
}

fn touching(changed: &[Changed], lo: u64, hi: u64) -> Option<&Changed> {
    changed
        .iter()
        .find(|c| c.offset < hi && lo < c.offset + c.len)
}

/// An absolute address of the image that new code carries, and so needs a relocation entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Absolute {
    /// RVA of the slot holding it.
    pub slot: u32,
    /// 4 or 8.
    pub len: u8,
    /// The address it holds.
    pub value: u64,
    /// The patch it is in.
    pub address: u64,
}

/// Decodes the changed bytes of executable sections and lists the absolute addresses of the
/// image in their instructions (32-bit memory displacements and immediates on x86, 64-bit
/// immediates and offsets on x86-64), in slots whose bytes the patch changed. Also returns the
/// code addresses the patched code computes (for the CFG check).
pub fn absolute_operands(
    info: &PeInfo,
    original: &[u8],
    out: &[u8],
    changed: &[Changed],
) -> (Vec<Absolute>, Vec<(u64, u64)>) {
    use iced_x86::{Decoder, DecoderOptions, Instruction, Register};
    let bitness = match info.machine {
        0x14c => 32,
        0x8664 => 64,
        _ => return (Vec::new(), Vec::new()),
    };
    let word = (bitness / 8) as usize;
    let mut abs = Vec::new();
    let mut code_refs = Vec::new();
    for c in changed {
        let Some((si, _)) = info.section_of_offset(c.offset) else {
            continue;
        };
        if !info.sections[si].executable() {
            continue;
        }
        let (Some(rva), Some(bytes)) = (
            info.offset_to_rva(c.offset),
            out.get(c.offset as usize..(c.offset + c.len) as usize),
        ) else {
            continue;
        };
        let ip = info.image_base + u64::from(rva);
        let mut dec = Decoder::with_ip(bitness, bytes, ip, DecoderOptions::NONE);
        let mut ins = Instruction::default();
        while dec.can_decode() {
            dec.decode_out(&mut ins);
            if ins.is_invalid() {
                break;
            }
            let at = (ins.ip() - ip) as usize;
            let co = dec.get_constant_offsets(&ins);
            let mut slots: Vec<(usize, usize)> = Vec::new();
            if co.has_displacement()
                && ins.memory_base() == Register::None
                && !ins.is_ip_rel_memory_operand()
                && co.displacement_size() == word
            {
                slots.push((at + co.displacement_offset(), co.displacement_size()));
            }
            if co.has_immediate() && co.immediate_size() == word {
                slots.push((at + co.immediate_offset(), co.immediate_size()));
            }
            if ins.is_ip_rel_memory_operand() {
                let target = ins.ip_rel_memory_address();
                if info.holds_address(target) {
                    code_refs.push((target, c.address));
                }
            }
            for (o, len) in slots {
                let Some(raw) = bytes.get(o..o + len) else {
                    continue;
                };
                let value = if len == 8 {
                    u64::from_le_bytes(raw.try_into().unwrap_or([0; 8]))
                } else {
                    u64::from(u32::from_le_bytes(raw.try_into().unwrap_or([0; 4])))
                };
                if !info.holds_address(value) {
                    continue;
                }
                code_refs.push((value, c.address));
                let file_at = c.offset as usize + o;
                // A number that was already there is left as it was (with or without an entry).
                if original.get(file_at..file_at + len) == Some(raw) {
                    continue;
                }
                abs.push(Absolute {
                    slot: rva + o as u32,
                    len: len as u8,
                    value,
                    address: c.address,
                });
            }
        }
    }
    (abs, code_refs)
}

/// Applies the PE fix-ups to `out` (the patched copy of `original`) for the `changed` ranges.
/// Returns what it did; an error when the result could not run as patched (a new absolute
/// address with no room for its relocation entry, or bytes past a section's room).
pub fn fix_up(
    original: &[u8],
    out: &mut [u8],
    changed: &[Changed],
) -> Result<Vec<FixEvent>, FixError> {
    let mut events = Vec::new();
    let Some(mut info) = PeInfo::parse(out) else {
        return Ok(events);
    };

    // Sections grow over bytes written into the padding past their VirtualSize.
    for c in changed {
        let Some((i, within)) = info.section_of_offset(c.offset) else {
            continue;
        };
        let s = &info.sections[i];
        let end = (u64::from(within) + c.len).min(u64::from(s.raw_size)) as u32;
        if end <= s.vsize {
            continue;
        }
        let room = info.room_end(i).saturating_sub(s.va);
        if end > room {
            return Err(FixError(format!(
                "the patch at {:#x} writes past the room section {} has in memory ({room:#x} \
                 bytes from {:#x}); patch inside the section instead",
                c.address, s.name, s.va
            )));
        }
        events.push(FixEvent {
            kind: "section_grown",
            address: Some(c.address),
            message: format!(
                "section {} grows from {:#x} to {end:#x} bytes in memory so the loader maps the \
                 bytes the patch at {:#x} writes past its old end",
                s.name, s.vsize, c.address
            ),
        });
        put32(out, s.header_off + 8, end);
        info.sections[i].vsize = end;
    }

    let entries = reloc_entries(&info, out);
    let mut kept: BTreeSet<u32> = BTreeSet::new();
    let mut free: Vec<(usize, u32)> = Vec::new(); // (entry offset, page) of ABSOLUTE entries
    for &(e, typ, slot, page) in &entries {
        let len: u64 = match typ {
            REL_HIGHLOW => 4,
            REL_DIR64 => 8,
            0 => {
                free.push((e, page));
                continue;
            }
            _ => {
                kept.insert(slot);
                continue;
            }
        };
        let Some(off) = info.rva_to_offset(slot).map(u64::from) else {
            continue;
        };
        let Some(c) = touching(changed, off, off + len) else {
            kept.insert(slot);
            continue;
        };
        let range = off as usize..(off + len) as usize;
        let (Some(before), Some(after)) = (original.get(range.clone()), out.get(range)) else {
            continue;
        };
        if before == after {
            kept.insert(slot);
            continue;
        }
        let value = if len == 8 {
            le64(after, 0).unwrap_or(0)
        } else {
            u64::from(le32(after, 0).unwrap_or(0))
        };
        if covered(changed, off, off + len) && info.holds_address(value) {
            kept.insert(slot);
            events.push(FixEvent {
                kind: "relocation_kept",
                address: Some(c.address),
                message: format!(
                    "the patch at {:#x} writes the address {value:#x} over the base relocation at \
                     RVA {slot:#x}; the entry stays, so the loader moves it with the image",
                    c.address
                ),
            });
            continue;
        }
        put16(out, e, 0);
        free.push((e, page));
        events.push(FixEvent {
            kind: "relocation_disabled",
            address: Some(c.address),
            message: format!(
                "the patch at {:#x} overwrites the base relocation at RVA {slot:#x}; the export \
                 turns that entry off, or the loader would add the load offset to the new bytes \
                 whenever the image is not at its preferred base (ASLR)",
                c.address
            ),
        });
    }

    if !info.relocatable() && info.dir(out, DIR_BASERELOC).is_none() {
        return Ok(events);
    }
    let (needs, _) = absolute_operands(&info, original, out, changed);
    let mut pending: Vec<Absolute> = Vec::new();
    for n in needs {
        if kept.contains(&n.slot) {
            continue;
        }
        let typ = if n.len == 8 { REL_DIR64 } else { REL_HIGHLOW };
        let page = n.slot & !0xfff;
        if let Some(pos) = free.iter().position(|&(_, p)| p == page) {
            let (e, _) = free.remove(pos);
            put16(out, e, (typ << 12) | (n.slot & 0xfff) as u16);
        } else {
            pending.push(n);
        }
        kept.insert(n.slot);
        events.push(FixEvent {
            kind: "relocation_added",
            address: Some(n.address),
            message: format!(
                "the patch at {:#x} carries the absolute address {:#x} at RVA {:#x}; the export \
                 adds a base relocation for it so it stays right when the image is moved",
                n.address, n.value, n.slot
            ),
        });
    }
    if !pending.is_empty() {
        append_relocations(&mut info, out, &pending)?;
    }
    Ok(events)
}

/// Writes new relocation blocks for `needs` after the table, in the free room of its section.
fn append_relocations(
    info: &mut PeInfo,
    out: &mut [u8],
    needs: &[Absolute],
) -> Result<(), FixError> {
    let first = needs[0];
    let no_room = |why: &str| {
        FixError(format!(
            "the patch at {:#x} carries the absolute address {:#x} (at RVA {:#x}), which needs a \
             base relocation, and {why}. Use position-independent code (on x86-64 a RIP-relative \
             `lea`), keep the address in a slot that already has an entry, or write the code \
             where the old code had an address",
            first.address, first.value, first.slot
        ))
    };
    let Some((rva, size)) = info.dir(out, DIR_BASERELOC) else {
        return Err(no_room("the file has no relocation table to add it to"));
    };
    let mut pages: Vec<u32> = needs.iter().map(|n| n.slot & !0xfff).collect();
    pages.sort_unstable();
    pages.dedup();
    let mut blocks = Vec::new();
    for page in pages {
        let mut entries: Vec<u16> = needs
            .iter()
            .filter(|n| n.slot & !0xfff == page)
            .map(|n| {
                let typ = if n.len == 8 { REL_DIR64 } else { REL_HIGHLOW };
                (typ << 12) | (n.slot & 0xfff) as u16
            })
            .collect();
        if entries.len() % 2 == 1 {
            entries.push(0);
        }
        blocks.extend_from_slice(&page.to_le_bytes());
        blocks.extend_from_slice(&(8 + 2 * entries.len() as u32).to_le_bytes());
        for e in entries {
            blocks.extend_from_slice(&e.to_le_bytes());
        }
    }
    let end_rva = rva.saturating_add(size);
    let Some(si) = info
        .sections
        .iter()
        .position(|s| rva >= s.va && end_rva <= s.va.saturating_add(s.raw_size))
    else {
        return Err(no_room("the relocation table is not inside one section"));
    };
    let s = info.sections[si].clone();
    let new_end = end_rva - s.va + blocks.len() as u32;
    if new_end > s.raw_size || new_end > info.room_end(si) - s.va {
        return Err(no_room(&format!(
            "section {} has no free room after the relocation table for {} more bytes",
            s.name,
            blocks.len()
        )));
    }
    let at = (s.raw_off + (end_rva - s.va)) as usize;
    let Some(dst) = out.get_mut(at..at + blocks.len()) else {
        return Err(no_room(
            "the relocation table's section is cut short in the file",
        ));
    };
    if dst.iter().any(|b| *b != 0) {
        return Err(no_room("the bytes after the relocation table are in use"));
    }
    dst.copy_from_slice(&blocks);
    put32(
        out,
        info.dirs_off + DIR_BASERELOC * 8 + 4,
        size + blocks.len() as u32,
    );
    if new_end > s.vsize {
        put32(out, s.header_off + 8, new_end);
        info.sections[si].vsize = new_end;
    }
    Ok(())
}

/// Drops the Authenticode signature: the certificate table's directory entry is cleared, and
/// with `truncate` the table itself is cut off when it is the last thing in the file. Returns
/// whether there was one.
pub fn strip_signature(out: &mut Vec<u8>, truncate: bool) -> bool {
    let Some(info) = PeInfo::parse(out) else {
        return false;
    };
    // The security directory holds a file offset, not an RVA.
    let Some((off, size)) = info.dir(out, DIR_SECURITY) else {
        return false;
    };
    let at = info.dirs_off + DIR_SECURITY * 8;
    put32(out, at, 0);
    put32(out, at + 4, 0);
    let end = u64::from(off) + u64::from(size);
    if truncate && (end == out.len() as u64 || end.next_multiple_of(8) == out.len() as u64) {
        out.truncate(off as usize);
    }
    true
}

/// True when the file carries an Authenticode signature.
pub fn has_signature(image: &[u8]) -> bool {
    PeInfo::parse(image).is_some_and(|i| i.dir(image, DIR_SECURITY).is_some())
}

/// The RVAs the image's CFG table lists as valid indirect-call targets; `None` when the file has
/// no CFG table.
fn guard_targets(info: &PeInfo, image: &[u8]) -> Option<BTreeSet<u32>> {
    if !info.guard_cf() {
        return None;
    }
    let (rva, size) = info.dir(image, DIR_LOAD_CONFIG)?;
    let lc = info.rva_to_offset(rva)? as usize;
    let lc_size = (le32(image, lc)?).min(size.max(le32(image, lc)?)) as usize;
    // GuardCFFunctionTable, GuardCFFunctionCount and GuardFlags.
    let (table_at, count_at, flags_at) = if info.is64 {
        (0x80, 0x88, 0x90)
    } else {
        (0x50, 0x54, 0x58)
    };
    if lc_size < flags_at + 4 {
        return None;
    }
    let (table, count) = if info.is64 {
        (le64(image, lc + table_at)?, le64(image, lc + count_at)?)
    } else {
        (
            u64::from(le32(image, lc + table_at)?),
            u64::from(le32(image, lc + count_at)?),
        )
    };
    let flags = le32(image, lc + flags_at)?;
    let stride = 4 + ((flags >> 28) & 0xf) as usize;
    let table_rva = u32::try_from(table.checked_sub(info.image_base)?).ok()?;
    let start = info.rva_to_offset(table_rva)? as usize;
    let mut out = BTreeSet::new();
    for i in 0..count.min(1 << 20) as usize {
        out.insert(le32(image, start + i * stride)?);
    }
    Some(out)
}

/// Warnings about pointers to code the patches write in an image built with Control Flow Guard:
/// a guarded indirect call to a target its table does not list stops the program.
pub fn cfg_findings(original: &[u8], out: &[u8], changed: &[Changed]) -> Vec<FixEvent> {
    let Some(info) = PeInfo::parse(out) else {
        return Vec::new();
    };
    let Some(targets) = guard_targets(&info, original) else {
        return Vec::new();
    };
    let mut refs: Vec<(u64, u64)> = absolute_operands(&info, original, out, changed).1;
    // Pointer-sized data a patch writes over a relocated slot (a function pointer, a vtable).
    let word = if info.is64 { 8 } else { 4 };
    for (off, len, _) in relocation_slots(original) {
        if len != word {
            continue;
        }
        let Some(c) = touching(changed, off, off + len) else {
            continue;
        };
        let r = off as usize..(off + len) as usize;
        if original.get(r.clone()) == out.get(r.clone()) {
            continue;
        }
        let Some(raw) = out.get(r) else { continue };
        let v = if word == 8 {
            le64(raw, 0).unwrap_or(0)
        } else {
            u64::from(le32(raw, 0).unwrap_or(0))
        };
        refs.push((v, c.address));
    }
    let mut seen = BTreeSet::new();
    let mut out_events = Vec::new();
    for (v, patch) in refs {
        let Some(rva) = v
            .checked_sub(info.image_base)
            .and_then(|r| u32::try_from(r).ok())
        else {
            continue;
        };
        if !info.executable_rva(rva) || targets.contains(&rva) || !seen.insert(rva) {
            continue;
        }
        out_events.push(FixEvent {
            kind: "cfg",
            address: Some(patch),
            message: format!(
                "the file uses Control Flow Guard and the patch at {patch:#x} makes a pointer to \
                 code at {v:#x}, which its CFG table does not list: a guarded indirect call (a \
                 virtual call, a function pointer) to it stops the program. A direct call or jump \
                 is fine; for an indirect one, point at a function the table lists"
            ),
        });
    }
    out_events
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PE32 image with .text at 0x1000 and .reloc at 0x2000 whose one block covers page
    /// 0x1000 with a HIGHLOW at 0x1011 and a padding entry, and 0x40 free bytes after it.
    fn image() -> Vec<u8> {
        let mut b = vec![0u8; 0x600];
        b[..2].copy_from_slice(b"MZ");
        put32(&mut b, 0x3c, 0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut b, 0x84, 0x14c);
        put16(&mut b, 0x86, 2);
        put16(&mut b, 0x94, 0xe0);
        let opt = 0x98;
        put16(&mut b, opt, 0x10b);
        put32(&mut b, opt + 28, 0x400000);
        put32(&mut b, opt + 32, 0x1000);
        put32(&mut b, opt + 36, 0x200);
        put32(&mut b, opt + 56, 0x3000);
        put16(&mut b, opt + 70, DLL_DYNAMIC_BASE);
        put32(&mut b, opt + 92, 16);
        let dirs = opt + 96;
        put32(&mut b, dirs + 5 * 8, 0x2000);
        put32(&mut b, dirs + 5 * 8 + 4, 12);
        let sec = opt + 0xe0;
        b[sec..sec + 5].copy_from_slice(b".text");
        put32(&mut b, sec + 8, 0x40);
        put32(&mut b, sec + 12, 0x1000);
        put32(&mut b, sec + 16, 0x200);
        put32(&mut b, sec + 20, 0x200);
        put32(&mut b, sec + 36, 0x6000_0020);
        let sec = sec + 40;
        b[sec..sec + 6].copy_from_slice(b".reloc");
        put32(&mut b, sec + 8, 12);
        put32(&mut b, sec + 12, 0x2000);
        put32(&mut b, sec + 16, 0x200);
        put32(&mut b, sec + 20, 0x400);
        put32(&mut b, sec + 36, 0x4200_0040);
        // .text: mov eax, [0x402000]; ret at 0x1010 (slot 0x1011); mov eax, 3; ret at 0x1020
        b[0x210..0x216].copy_from_slice(&[0xa1, 0x00, 0x20, 0x40, 0x00, 0xc3]);
        b[0x220..0x226].copy_from_slice(&[0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3]);
        // .reloc: page 0x1000, size 12, HIGHLOW 0x011, ABSOLUTE padding
        put32(&mut b, 0x400, 0x1000);
        put32(&mut b, 0x404, 12);
        put16(&mut b, 0x408, 0x3011);
        b
    }

    fn change(b: &mut [u8], off: usize, bytes: &[u8]) -> Changed {
        b[off..off + bytes.len()].copy_from_slice(bytes);
        Changed {
            offset: off as u64,
            len: bytes.len() as u64,
            address: 0x400000 + off as u64 + 0xe00,
        }
    }

    #[test]
    fn a_number_over_a_relocated_slot_turns_its_entry_off() {
        let orig = image();
        let mut out = orig.clone();
        let c = change(&mut out, 0x210, &[0xb8, 0x05, 0x00, 0x00, 0x00]);
        let ev = fix_up(&orig, &mut out, &[c]).expect("fixed");
        assert!(ev.iter().any(|e| e.kind == "relocation_disabled"), "{ev:?}");
        assert_eq!(le16(&out, 0x408), Some(0));
        assert!(relocation_slots(&out).is_empty());
    }

    #[test]
    fn an_address_over_a_relocated_slot_keeps_its_entry() {
        let orig = image();
        let mut out = orig.clone();
        let c = change(&mut out, 0x210, &[0xa1, 0x04, 0x20, 0x40, 0x00]);
        let ev = fix_up(&orig, &mut out, &[c]).expect("fixed");
        assert!(ev.iter().any(|e| e.kind == "relocation_kept"), "{ev:?}");
        assert_eq!(le16(&out, 0x408), Some(0x3011));
    }

    #[test]
    fn new_absolute_addresses_get_entries_in_the_free_slot_and_a_new_block() {
        let orig = image();
        let mut out = orig.clone();
        // mov eax, [0x402004] at 0x1020: slot 0x1021, same page, takes the padding entry.
        let c = change(&mut out, 0x220, &[0xa1, 0x04, 0x20, 0x40, 0x00]);
        let ev = fix_up(&orig, &mut out, &[c]).expect("fixed");
        assert!(ev.iter().any(|e| e.kind == "relocation_added"), "{ev:?}");
        assert_eq!(le16(&out, 0x40a), Some(0x3021));
        let slots: Vec<u32> = relocation_slots(&out).iter().map(|s| s.2).collect();
        assert_eq!(slots, vec![0x1011, 0x1021]);

        // Two new ones on the page: the second needs a block of its own after the table.
        let mut out = orig.clone();
        let a = change(&mut out, 0x220, &[0xa1, 0x04, 0x20, 0x40, 0x00]);
        let b = change(&mut out, 0x230, &[0x68, 0x08, 0x20, 0x40, 0x00]);
        fix_up(&orig, &mut out, &[a, b]).expect("fixed");
        let slots: Vec<u32> = relocation_slots(&out).iter().map(|s| s.2).collect();
        assert_eq!(slots, vec![0x1011, 0x1021, 0x1031]);
        assert_eq!(le32(&out, 0x98 + 96 + 5 * 8 + 4), Some(24));
        let reloc_vsize = le32(&out, 0x98 + 0xe0 + 40 + 8);
        assert_eq!(reloc_vsize, Some(24));
    }

    #[test]
    fn bytes_past_the_virtual_size_grow_the_section() {
        let orig = image();
        let mut out = orig.clone();
        let c = change(&mut out, 0x250, &[0x90, 0xc3]);
        let ev = fix_up(&orig, &mut out, &[c]).expect("fixed");
        assert!(ev.iter().any(|e| e.kind == "section_grown"), "{ev:?}");
        assert_eq!(le32(&out, 0x98 + 0xe0 + 8), Some(0x52));
    }

    #[test]
    fn a_pointer_to_code_the_cfg_table_does_not_list_is_reported() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/msvc/bin/gate-x64.exe");
        let orig = std::fs::read(p).expect("corpus binary");
        let info = PeInfo::parse(&orig).expect("pe");
        assert!(info.guard_cf());
        // check_license at 0x140001550 becomes `lea rax, [rip + target]`.
        let at = 0x1550u32;
        let off = info.rva_to_offset(at).expect("mapped") as usize;
        let lea = |target: u64| {
            let rel = (target as i64 - (0x1_4000_0000 + u64::from(at) + 7) as i64) as i32;
            let mut b = vec![0x48, 0x8d, 0x05];
            b.extend_from_slice(&rel.to_le_bytes());
            b
        };
        let findings = |target: u64| {
            let mut out = orig.clone();
            let c = change(&mut out, off, &lea(target));
            let c = Changed {
                address: 0x1_4000_0000 + u64::from(at),
                ..c
            };
            cfg_findings(&orig, &out, &[c])
        };
        // shapes::Square::area is a virtual method, so the table lists it.
        assert!(findings(0x1_4000_14c0).is_empty());
        let f = findings(0x1_4000_1554);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "cfg");
        // A pointer to data is not a CFG matter.
        let rdata = info
            .sections
            .iter()
            .find(|s| s.name == ".rdata")
            .expect(".rdata");
        assert!(findings(0x1_4000_0000 + u64::from(rdata.va)).is_empty());
    }

    #[test]
    fn the_signature_is_dropped_and_cut_off_at_the_end() {
        let mut b = image();
        b.extend_from_slice(&[0xaa; 0x20]);
        let dirs = 0x98 + 96;
        put32(&mut b, dirs + 4 * 8, 0x600);
        put32(&mut b, dirs + 4 * 8 + 4, 0x20);
        assert!(has_signature(&b));
        let mut out = b.clone();
        assert!(strip_signature(&mut out, true));
        assert_eq!(out.len(), 0x600);
        assert!(!has_signature(&out));
        let mut kept = b.clone();
        assert!(strip_signature(&mut kept, false));
        assert_eq!(kept.len(), 0x620);
    }
}

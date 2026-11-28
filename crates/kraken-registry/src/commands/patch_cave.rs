//! `patch_cave`: code that does not fit where it goes, placed in a code cave.
//!
//! The text is assembled into the unused padding at the end of an executable section of a PE
//! file (the bytes between a section's `VirtualSize` and its raw size on disk), followed by a
//! jump back; the instructions at the address become a jump to it. Two ordinary patches record
//! it: an offset patch for the cave (the padding is not mapped, so it has no address in the
//! engine) and an address patch for the jump. The export grows the section over the cave so the
//! loader maps it (`pefix`).

use std::path::PathBuf;

use async_trait::async_trait;
use kraken_engine::{Cap, unsupported};
use kraken_model::Patch;
use kraken_proto::{ErrorCode, Hex64, PatchKind, ProtoError, hex_bytes, sanitize};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::command::{Command, CommandKind, CommandSpec, Permission};
use crate::context::CallContext;
use crate::patchops::{self, Isa};
use crate::pefix::PeInfo;
use crate::session::{Session, blocking};

use super::locator;
use super::patch::{
    MAX_ASSEMBLY_LINE, MAX_ASSEMBLY_LINES, MAX_PATCH_BYTES, MAX_PATCH_NOTE, PatchEditOut,
    sanitize_multiline, set_patch, set_patch_target,
};
use super::patch_intent::{decode_new, instructions, line};

/// Length of the `jmp rel32` at the site and at the end of the cave.
const JMP_LEN: usize = 5;
/// Caves start on this alignment, as compilers align functions.
const CAVE_ALIGN: u32 = 16;

fn invalid(msg: impl Into<String>) -> ProtoError {
    ProtoError::new(ErrorCode::InvalidArgument, msg)
}

/// Arguments of `patch_cave`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchCaveArgs {
    /// Address of the first instruction to replace, as `0x...`; at least 5 bytes of whole
    /// instructions from here become the jump to the cave.
    pub address: Hex64,
    /// The code to run instead, one instruction per line or separated by `;`. It replaces the
    /// instructions in `old_disassembly`, then jumps back; end it with `ret` to return instead.
    pub text: String,
    /// A short note on why, at most 1000 characters.
    #[serde(default)]
    pub note: Option<String>,
    /// The patch set to put both patches in (see `patch_group_set`).
    #[serde(default)]
    pub group: Option<String>,
    /// Only report what would be written; record nothing (default false).
    #[serde(default)]
    pub preview: bool,
}

/// Result of `patch_cave`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PatchCaveOut {
    /// The address whose instructions became the jump.
    pub address: Hex64,
    /// Where the cave code is loaded.
    pub cave_address: Hex64,
    /// The cave's file offset (its patch is keyed by it).
    pub cave_offset: Hex64,
    /// The section whose padding holds the cave.
    pub section: String,
    /// Where the cave jumps back to.
    pub resume_address: Hex64,
    /// The bytes written at `address`: the jump and NOP padding, as lower-case hex.
    pub jump: String,
    /// The bytes written in the cave: the code and the jump back, as lower-case hex.
    pub cave_bytes: String,
    /// The instructions the jump replaces.
    pub old_disassembly: Vec<String>,
    /// The cave code decoded, one instruction per line; empty when the emulator's SLEIGH specs
    /// are not installed.
    pub cave_disassembly: Vec<String>,
    /// Things to know.
    pub notes: Vec<String>,
    /// True when `preview` was set and nothing was recorded.
    pub preview: bool,
    /// The cave's patch as the log took it; absent for a preview.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cave_edit: Option<PatchEditOut>,
    /// The jump's patch as the log took it; absent for a preview.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_edit: Option<PatchEditOut>,
}

/// A run of free padding in an executable section: file offsets and the RVA of `start`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaveRoom {
    /// The section's name.
    pub section: String,
    /// First free file offset (aligned).
    pub start: u64,
    /// One past the last usable file offset.
    pub end: u64,
    /// RVA of `start`.
    pub rva: u32,
}

/// The free padding of each executable section of `image`: past `VirtualSize`, inside the raw
/// data and the room before the next section, not under a staged offset patch (`taken`), and
/// all zero or `int3` bytes on disk.
pub fn cave_rooms(image: &[u8], taken: &[(u64, u64)]) -> Vec<CaveRoom> {
    let Some(info) = PeInfo::parse(image) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, s) in info.sections.iter().enumerate() {
        if !s.executable() || s.raw_size <= s.vsize {
            continue;
        }
        let room = info.room_end(i).saturating_sub(s.va).min(s.raw_size);
        if room <= s.vsize {
            continue;
        }
        let base = u64::from(s.raw_off);
        let mut start = base + u64::from(s.vsize);
        let end = (base + u64::from(room)).min(image.len() as u64);
        for &(a, b) in taken {
            if a < end && b > start {
                start = start.max(b);
            }
        }
        // Align the RVA, then keep only the zero or int3 run from there.
        let rva = |off: u64| s.va + (off - base) as u32;
        let aligned = rva(start).next_multiple_of(CAVE_ALIGN);
        start = base + u64::from(aligned - s.va);
        if start >= end {
            continue;
        }
        let used = image[start as usize..end as usize]
            .iter()
            .position(|b| *b != 0 && *b != 0xcc)
            .map_or(end, |n| start + n as u64);
        if used > start {
            out.push(CaveRoom {
                section: s.name.clone(),
                start,
                end: used,
                rva: aligned,
            });
        }
    }
    out
}

/// `jmp rel32` from `from` to `to`, or `None` when the distance does not fit in 32 bits.
fn jmp(from: u64, to: u64) -> Option<Vec<u8>> {
    let rel = i32::try_from(to as i64 - (from as i64 + JMP_LEN as i64)).ok()?;
    let mut b = vec![0xe9];
    b.extend_from_slice(&rel.to_le_bytes());
    Some(b)
}

/// Runs longer code than fits in place, from a code cave.
pub struct PatchCave;

#[async_trait]
impl Command for PatchCave {
    type Args = PatchCaveArgs;
    type Output = PatchCaveOut;

    fn spec() -> CommandSpec {
        CommandSpec::new(
            "patch_cave",
            "Run assembly that does not fit in place from a code cave, with a jump there and back",
            CommandKind::Mutation,
            Permission::Mutating,
        )
        .doc(
            "For code longer than the instructions it replaces (where `patch_asm` would overwrite \
             what follows). Assembles `text` into free padding at the end of an executable \
             section of a PE file (x86, x86-64), adds a jump back to the instruction after the \
             replaced ones, and turns the instructions at `address` into a jump to the cave. \
             `text` replaces the instructions listed in `old_disassembly`, so repeat any of them \
             that are still needed, or end with `ret`. Records two ordinary patches (an offset \
             patch for the cave, an address patch for the jump): logged, undoable, nothing on \
             disk until `patch_export`, which grows the section so the loader maps the cave. \
             `preview` records nothing.\n\
             Example: patch_cave {\"address\": \"0x140001600\", \"text\": \"mov eax, 5\\nimul eax, eax, 7\\nadd eax, 1\\nret\"}",
        )
        .details(
            "The cave is the bytes between a section's VirtualSize and its raw size on disk that \
             are zero or int3, aligned to 16 and after any cave already staged; when there is no \
             room the answer says how much there is. Function and label names work in `text` as \
             in `patch_asm`, and branches are encoded for the cave's address. Undo both patches \
             (or remove both) to take the cave out; the jump alone would run whatever the cave \
             bytes on disk are.",
        )
        .needs(&[Cap::Assembler, Cap::Memory, Cap::Disassembler])
    }

    async fn run(
        &self,
        s: &Session,
        ctx: &CallContext,
        args: PatchCaveArgs,
    ) -> Result<PatchCaveOut, ProtoError> {
        let text = sanitize_multiline(&args.text).trim().to_string();
        let lines: Vec<&str> = text
            .split([';', '\n'])
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if lines.is_empty() {
            return Err(invalid(
                "text is empty; give the instructions to run in the cave",
            ));
        }
        if lines.len() > MAX_ASSEMBLY_LINES
            || lines.iter().any(|l| l.chars().count() > MAX_ASSEMBLY_LINE)
        {
            return Err(invalid(format!(
                "give at most {MAX_ASSEMBLY_LINES} instructions of at most {MAX_ASSEMBLY_LINE} \
                 characters each"
            )));
        }
        let note = sanitize(args.note.as_deref().unwrap_or(""))
            .trim()
            .to_string();
        if note.chars().count() > MAX_PATCH_NOTE {
            return Err(invalid(format!(
                "note is longer than {MAX_PATCH_NOTE} characters"
            )));
        }
        let project = s.project()?;
        let binary = PathBuf::from(project.meta().binary_path);
        let image = blocking(move || {
            std::fs::read(&binary).map_err(|e| {
                ProtoError::new(
                    ErrorCode::NotFound,
                    format!("cannot read the project's binary {}: {e}", binary.display()),
                )
            })
        })
        .await?;
        let info = PeInfo::parse(&image).ok_or_else(|| {
            ProtoError::new(
                ErrorCode::Unsupported,
                "patch_cave writes code caves into PE files (x86 and x86-64); for this file use \
                 patch_asm with code that fits",
            )
        })?;
        let isa = match info.machine {
            0x14c => Isa::X86,
            0x8664 => Isa::X86_64,
            m => {
                return Err(ProtoError::new(
                    ErrorCode::Unsupported,
                    format!(
                        "patch_cave knows x86 and x86-64 PE files; this one is for machine \
                         {m:#x}. Use patch_asm with code that fits"
                    ),
                ));
            }
        };

        // The whole instructions the jump covers.
        let rows = instructions(&project, ctx, args.address, 16).await?;
        let lens: Vec<usize> = rows.iter().map(|r| r.bytes.len() / 2).collect();
        let covered = patchops::cover(&lens, JMP_LEN).ok_or_else(|| {
            invalid(format!(
                "the instructions at {} are too short to hold a {JMP_LEN}-byte jump",
                args.address.to_hex()
            ))
        })?;
        let used = lens
            .iter()
            .scan(0, |t, l| {
                *t += l;
                Some(*t)
            })
            .position(|t| t >= covered)
            .map_or(rows.len(), |i| i + 1);
        let replaced = &rows[..used];
        let resume = args.address.0 + covered as u64;

        let all = project.with_store(|st| st.all_patches()).await?;
        let site_end = resume;
        if let Some(other) = all.iter().find(|p| {
            p.kind == PatchKind::Va
                && p.address != args.address.0
                && p.address < site_end
                && p.address + p.replacement.len() as u64 > args.address.0
        }) {
            return Err(invalid(format!(
                "the jump would cover {:#x}..{site_end:#x}, which the patch at {:#x} overlaps; \
                 remove it first (patch_remove)",
                args.address.0, other.address
            )));
        }
        let taken: Vec<(u64, u64)> = all
            .iter()
            .filter(|p: &&Patch| p.kind == PatchKind::Offset)
            .map(|p| (p.address, p.address + p.replacement.len() as u64))
            .collect();
        let rooms = cave_rooms(&image, &taken);
        if rooms.is_empty() {
            return Err(invalid(
                "this file has no free padding at the end of an executable section for a code \
                 cave; shorten the code so patch_asm can write it in place",
            ));
        }

        let engine = project.engine();
        let asm = engine.assembler().ok_or_else(|| unsupported("assembler"))?;
        let mut chosen = None;
        let mut largest = 0u64;
        for room in &rooms {
            let cave_va = info.image_base + u64::from(room.rva);
            let block = asm
                .assemble_block(&locator(Hex64(cave_va)), &text, &ctx.cancel)
                .await?;
            if block.bytes.is_empty() {
                return Err(invalid("the text assembled to no bytes"));
            }
            let mut code = block.bytes;
            let back = jmp(cave_va + code.len() as u64, resume)
                .ok_or_else(|| invalid("the cave is too far from the code to jump back"))?;
            code.extend(back);
            largest = largest.max(room.end - room.start);
            if code.len() as u64 <= room.end - room.start && code.len() <= MAX_PATCH_BYTES {
                chosen = Some((room.clone(), cave_va, code));
                break;
            }
        }
        let Some((room, cave_va, cave_bytes)) = chosen else {
            return Err(invalid(format!(
                "the code and its jump back do not fit in a code cave: the largest free padding \
                 is {largest} bytes; shorten the code"
            )));
        };
        let mut jump = jmp(args.address.0, cave_va)
            .ok_or_else(|| invalid("the cave is too far from the address for a 32-bit jump"))?;
        if covered > JMP_LEN {
            jump.extend(patchops::nop(isa, covered - JMP_LEN).map_err(|e| invalid(e.0))?);
        }

        let mut notes = vec![format!(
            "{} instruction{} ({} bytes) at {cave_va:#x} in the padding of section {}, then a \
             jump back to {resume:#x}",
            lines.len(),
            if lines.len() == 1 { "" } else { "s" },
            cave_bytes.len() - JMP_LEN,
            room.section
        )];
        if used > 1 {
            notes.push(format!(
                "the jump replaces {used} instructions (listed in old_disassembly); the cave \
                 code runs instead of all of them"
            ));
        }
        notes
            .push("patch_export grows the section over the cave so the loader maps it".to_string());
        let cave_disassembly = {
            let bytes = cave_bytes.clone();
            tokio::task::spawn_blocking(move || decode_new(isa, cave_va, &bytes))
                .await
                .ok()
                .flatten()
                .unwrap_or_default()
        };
        let mut out = PatchCaveOut {
            address: args.address,
            cave_address: Hex64(cave_va),
            cave_offset: Hex64(room.start),
            section: room.section.clone(),
            resume_address: Hex64(resume),
            jump: hex_bytes(&jump),
            cave_bytes: hex_bytes(&cave_bytes),
            old_disassembly: replaced.iter().map(line).collect(),
            cave_disassembly,
            notes,
            preview: args.preview,
            cave_edit: None,
            jump_edit: None,
        };
        if args.preview {
            return Ok(out);
        }
        let label = if note.is_empty() {
            "code cave".to_string()
        } else {
            note.clone()
        };
        out.cave_edit = Some(
            set_patch_target(
                s,
                ctx,
                (PatchKind::Offset, room.start),
                cave_bytes,
                format!("{label} (cave for {})", args.address.to_hex()),
                args.group.clone(),
                None,
            )
            .await?,
        );
        out.jump_edit = Some(
            set_patch(
                s,
                ctx,
                args.address,
                jump,
                format!("{label} (jump to the cave at {cave_va:#x})"),
                args.group,
            )
            .await?,
        );
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jumps_reach_both_ways() {
        assert_eq!(jmp(0x1000, 0x1010), Some(vec![0xe9, 0x0b, 0, 0, 0]));
        assert_eq!(
            jmp(0x1010, 0x1000),
            Some(vec![0xe9, 0xeb, 0xff, 0xff, 0xff])
        );
        assert_eq!(jmp(0, 0x1_0000_0000), None);
    }

    #[test]
    fn the_rooms_skip_staged_caves_and_used_bytes() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/pe/bin/win_dll-x64-O0.dll");
        let image = std::fs::read(p).expect("corpus binary");
        let rooms = cave_rooms(&image, &[]);
        assert!(!rooms.is_empty());
        let r = &rooms[0];
        assert_eq!(r.rva % CAVE_ALIGN, 0);
        assert!(
            image[r.start as usize..r.end as usize]
                .iter()
                .all(|b| *b == 0 || *b == 0xcc)
        );
        let after = cave_rooms(&image, &[(r.start, r.start + 20)]);
        assert_eq!(after[0].start, r.start + 32, "{after:?}");
    }
}

//! Source fixes for Windows, where `long` is 32 bits wide (LLP64).
//!
//! Ghidra's C++ parses 64-bit numbers with the `long` conversions in two files: the Sleigh
//! scanner reads every integer of a specification with `std::stoul`, so constants above
//! 0xffffffff fail with "Parsed integer is too big (overflow)", and `AddrSpace::read` turns an
//! address string into an offset with `strtoul`, which saturates 64-bit addresses such as
//! 0x140001000. The fix uses the `long long` conversions, which are the same functions as the
//! `long` ones on LP64 Linux. Linux builds compile the pristine files, so the Sleigh output and
//! the library stay those of Ghidra's own build.
//!
//! Shared by `build.rs` (the decompiler library) and `cargo xtask native-sla` (the Sleigh
//! compiler) through `#[path]`.

/// One file's replacements: the text to find, its replacement and how often it must occur.
pub struct Fix {
    pub file: &'static str,
    pub edits: &'static [(&'static str, &'static str, usize)],
}

/// Every file that needs a fix on Windows. The decompiler library compiles `space`; the Sleigh
/// compiler compiles both.
pub const FIXES: &[Fix] = &[
    Fix {
        file: "slghscan",
        edits: &[("std::stoul(numtext", "std::stoull(numtext", 1)],
    },
    Fix {
        file: "space",
        edits: &[("strtoul(", "strtoull(", 4)],
    },
];

/// The fix for `file` (a source name without `.cc`), if it has one.
pub fn fix_for(file: &str) -> Option<&'static Fix> {
    FIXES.iter().find(|f| f.file == file)
}

/// Applies `fix` to `text`. Fails when a replaced text does not occur exactly as often as
/// expected, so a change in the pinned sources is noticed instead of silently left unfixed.
pub fn apply(fix: &Fix, text: &str) -> Result<String, String> {
    let mut out = text.to_string();
    for (from, to, count) in fix.edits {
        let found = out.matches(from).count();
        if found != *count {
            return Err(format!(
                "{}.cc: expected {count} occurrence(s) of `{from}`, found {found}; the Windows \
                 fix in crates/engine-native-sys/longfix.rs needs updating",
                fix.file
            ));
        }
        out = out.replace(from, to);
    }
    Ok(out)
}

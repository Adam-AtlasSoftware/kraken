//! The decisions of the Windows sandbox that need no Windows call: which token groups become
//! deny-only, the job limits, the process mitigations, the command line and the environment
//! block. Kept apart from the FFI so they are tested on every platform.

// elsewhere only the tests use it
#![cfg_attr(not(windows), allow(dead_code))]

use std::ffi::{OsStr, OsString};
use std::path::Path;

use super::{ConfinementOptions, ConfinementReport};

/// `SE_GROUP_USE_FOR_DENY_ONLY`: the group only matches deny entries.
pub(crate) const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;
/// `SE_GROUP_INTEGRITY`: the integrity label of the token, not a real group.
pub(crate) const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
/// `SE_GROUP_LOGON_ID`: the logon session's SID.
pub(crate) const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

/// Job limit flags (`JOB_OBJECT_LIMIT_*`).
pub(crate) const JOB_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
pub(crate) const JOB_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
pub(crate) const JOB_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0000_0400;
pub(crate) const JOB_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

/// UI restrictions (`JOB_OBJECT_UILIMIT_*`): every class there is.
pub(crate) const UI_LIMIT_HANDLES: u32 = 0x0001;
pub(crate) const UI_LIMIT_READCLIPBOARD: u32 = 0x0002;
pub(crate) const UI_LIMIT_WRITECLIPBOARD: u32 = 0x0004;
pub(crate) const UI_LIMIT_SYSTEMPARAMETERS: u32 = 0x0008;
pub(crate) const UI_LIMIT_DISPLAYSETTINGS: u32 = 0x0010;
pub(crate) const UI_LIMIT_GLOBALATOMS: u32 = 0x0020;
pub(crate) const UI_LIMIT_DESKTOP: u32 = 0x0040;
pub(crate) const UI_LIMIT_EXITWINDOWS: u32 = 0x0080;

/// `PROCESS_CREATION_MITIGATION_POLICY_*_ALWAYS_ON` bits (`winbase.h`); windows-sys has no names
/// for them.
pub(crate) const MITIGATION_HEAP_TERMINATE: u64 = 1 << 12;
pub(crate) const MITIGATION_EXTENSION_POINT_DISABLE: u64 = 1 << 32;
pub(crate) const MITIGATION_IMAGE_LOAD_NO_REMOTE: u64 = 1 << 52;
pub(crate) const MITIGATION_IMAGE_LOAD_NO_LOW_LABEL: u64 = 1 << 56;

/// The mandatory label that lets a Low integrity process write a directory and everything
/// created in it: no-write-up at Low, inherited by files and subdirectories.
pub(crate) const LOW_LABEL_SDDL: &str = "S:(ML;OICI;NW;;;LW)";

/// Whether a group of the caller's token becomes deny-only in the child's token. Only groups
/// that carry administrative power go: the built-in aliases (Administrators, Backup Operators,
/// Power Users and the rest, but not Users), "local account and member of Administrators" and
/// the domain's administrative groups. The groups ordinary access depends on (Everyone, Users,
/// Authenticated Users, INTERACTIVE, the logon session, the domain users) stay, or the child could
/// not load system libraries or read the program it is given.
pub(crate) fn deny_only(sid: &str, attributes: u32) -> bool {
    if attributes & (SE_GROUP_INTEGRITY | SE_GROUP_USE_FOR_DENY_ONLY) != 0
        || attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID
    {
        return false;
    }
    if let Some(alias) = sid.strip_prefix("S-1-5-32-") {
        return alias != "545";
    }
    if sid == "S-1-5-114" {
        return true;
    }
    if let Some(domain) = sid.strip_prefix("S-1-5-21-") {
        // Domain Admins, Cert Publishers, Schema Admins, Enterprise Admins, Group Policy
        // Creator Owners, Key Admins, Enterprise Key Admins.
        let rid = domain.rsplit('-').next().unwrap_or_default();
        return matches!(rid, "512" | "517" | "518" | "519" | "520" | "526" | "527");
    }
    false
}

/// What the job object of a child enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JobPolicy {
    /// `JOB_OBJECT_LIMIT_*` flags.
    pub limit_flags: u32,
    /// Active process limit (with [`JOB_LIMIT_ACTIVE_PROCESS`]).
    pub active_processes: u32,
    /// Committed memory per process in bytes (with [`JOB_LIMIT_PROCESS_MEMORY`]).
    pub process_memory: u64,
    /// `JOB_OBJECT_UILIMIT_*` flags.
    pub ui: u32,
}

/// The job of a confined child: it dies with the job's last handle (held by the host), an
/// unhandled exception ends it without the error reporting dialog, it may not start another
/// process unless the options allow it, its committed memory is capped when asked, and it may not
/// touch the desktop, the clipboard, global atoms or another process's windows.
pub(crate) fn job_policy(opts: &ConfinementOptions) -> JobPolicy {
    let mut limit_flags = JOB_LIMIT_KILL_ON_JOB_CLOSE | JOB_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    let mut active_processes = 0;
    if !opts.allow_child_processes {
        limit_flags |= JOB_LIMIT_ACTIVE_PROCESS;
        active_processes = 1;
    }
    let process_memory = opts
        .memory_limit_mb
        .filter(|mb| *mb > 0)
        .map_or(0, |mb| mb.saturating_mul(1 << 20));
    if process_memory > 0 {
        limit_flags |= JOB_LIMIT_PROCESS_MEMORY;
    }
    JobPolicy {
        limit_flags,
        active_processes,
        process_memory,
        ui: UI_LIMIT_HANDLES
            | UI_LIMIT_READCLIPBOARD
            | UI_LIMIT_WRITECLIPBOARD
            | UI_LIMIT_SYSTEMPARAMETERS
            | UI_LIMIT_DISPLAYSETTINGS
            | UI_LIMIT_GLOBALATOMS
            | UI_LIMIT_DESKTOP
            | UI_LIMIT_EXITWINDOWS,
    }
}

/// Process mitigations: no AppInit DLLs or other extension points, no images from remote
/// shares, heap corruption ends the process. Without child processes, also no image that
/// carries a Low label, so nothing the child wrote into its own (Low-labelled) directories can be
/// loaded as code; a child that runs other programs (the Ghidra JVM unpacks native libraries
/// into its temp directory) keeps that ability.
pub(crate) fn mitigations(opts: &ConfinementOptions) -> u64 {
    let mut m = MITIGATION_HEAP_TERMINATE
        | MITIGATION_EXTENSION_POINT_DISABLE
        | MITIGATION_IMAGE_LOAD_NO_REMOTE;
    if !opts.allow_child_processes {
        m |= MITIGATION_IMAGE_LOAD_NO_LOW_LABEL;
    }
    m
}

/// One argument quoted the way the Microsoft C runtime parses it back.
fn quote_arg(arg: &str, out: &mut String) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
}

/// The command line: the program (always quoted, it is a path) and the arguments.
pub(crate) fn command_line(program: &Path, args: &[OsString]) -> String {
    let mut s = String::new();
    s.push('"');
    s.push_str(&program.to_string_lossy());
    s.push('"');
    for a in args {
        s.push(' ');
        quote_arg(&a.to_string_lossy(), &mut s);
    }
    s
}

/// UTF-16 of `s` without a terminator.
pub(crate) fn wide(s: &OsStr) -> Vec<u16> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().collect()
    }
    #[cfg(not(windows))]
    {
        s.to_string_lossy().encode_utf16().collect()
    }
}

/// UTF-16 of `s` with a terminating NUL.
pub(crate) fn wide_nul(s: &OsStr) -> Vec<u16> {
    let mut w = wide(s);
    w.push(0);
    w
}

/// The environment block for `CREATE_UNICODE_ENVIRONMENT`: `NAME=value` entries sorted by name
/// without regard to case, as Windows expects, each NUL-terminated, then one more NUL. Later
/// duplicates (by case-insensitive name) win.
pub(crate) fn env_block(env: &[(OsString, OsString)]) -> Vec<u16> {
    let mut vars: Vec<(String, &OsString, &OsString)> = Vec::new();
    for (k, v) in env {
        let key = k.to_string_lossy().to_uppercase();
        vars.retain(|(existing, _, _)| *existing != key);
        vars.push((key, k, v));
    }
    vars.sort_by(|a, b| a.0.cmp(&b.0));
    let mut block = Vec::new();
    for (_, k, v) in vars {
        block.extend(wide(k));
        block.push(u16::from(b'='));
        block.extend(wide(v));
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

/// What the Windows spawner managed to apply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Applied {
    pub restricted_token: bool,
    pub low_integrity: bool,
    pub job: Option<JobPolicy>,
    pub ui_restricted: bool,
}

/// The report for what was applied. Reads and the network are never limited on Windows.
pub(crate) fn report(applied: &Applied) -> ConfinementReport {
    let job = applied.job;
    ConfinementReport {
        restricted_token: applied.restricted_token,
        low_integrity: applied.low_integrity,
        child_processes_denied: job.is_some_and(|j| j.limit_flags & JOB_LIMIT_ACTIVE_PROCESS != 0),
        ui_restricted: applied.ui_restricted,
        memory_limit: job
            .filter(|j| j.limit_flags & JOB_LIMIT_PROCESS_MEMORY != 0)
            .map(|j| j.process_memory),
        parent_death_signal: job.is_some_and(|j| j.limit_flags & JOB_LIMIT_KILL_ON_JOB_CLOSE != 0),
        ..ConfinementReport::none()
    }
}

/// The refusal when the Windows sandbox cannot be set up.
pub(crate) fn refusal(program: &Path, step: &str, err: &dyn std::fmt::Display) -> String {
    format!(
        "the Windows sandbox for {} could not be set up ({step}: {err}); refusing to run it \
         unconfined. Set KRAKEN_ALLOW_UNCONFINED=1 (or `allow_unconfined = true` in the config \
         file) to run it without the sandbox, at your own risk: it then runs as you and can \
         change your files",
        program.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_administrative_groups_become_deny_only() {
        for sid in [
            "S-1-5-32-544",
            "S-1-5-32-551",
            "S-1-5-32-547",
            "S-1-5-114",
            "S-1-5-21-1-2-3-512",
            "S-1-5-21-1-2-3-519",
        ] {
            assert!(deny_only(sid, 0x7), "{sid}");
        }
        for sid in [
            "S-1-1-0",
            "S-1-5-32-545",
            "S-1-5-11",
            "S-1-5-4",
            "S-1-2-0",
            "S-1-2-1",
            "S-1-5-15",
            "S-1-5-113",
            "S-1-5-21-1-2-3-513",
            "S-1-5-21-1-2-3-1001",
            "S-1-16-8192",
        ] {
            assert!(!deny_only(sid, 0x7), "{sid}");
        }
        // the logon session, the integrity label and groups that are deny-only already stay
        assert!(!deny_only("S-1-5-5-0-1234", SE_GROUP_LOGON_ID | 0x7));
        assert!(!deny_only("S-1-5-32-544", SE_GROUP_INTEGRITY));
        assert!(!deny_only("S-1-5-32-544", SE_GROUP_USE_FOR_DENY_ONLY));
    }

    #[test]
    fn the_job_kills_on_close_and_allows_one_process() {
        let p = job_policy(&ConfinementOptions::default());
        assert_eq!(
            p.limit_flags,
            JOB_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
                | JOB_LIMIT_ACTIVE_PROCESS
        );
        assert_eq!(p.active_processes, 1);
        assert_eq!(p.process_memory, 0);
        assert_eq!(p.ui, 0xff, "every UI restriction class");

        let p = job_policy(&ConfinementOptions {
            allow_child_processes: true,
            memory_limit_mb: Some(512),
            ..ConfinementOptions::default()
        });
        assert_eq!(p.limit_flags & JOB_LIMIT_ACTIVE_PROCESS, 0);
        assert_ne!(p.limit_flags & JOB_LIMIT_PROCESS_MEMORY, 0);
        assert_eq!(p.process_memory, 512 << 20);
        assert_eq!(
            job_policy(&ConfinementOptions {
                memory_limit_mb: Some(0),
                ..ConfinementOptions::default()
            })
            .limit_flags
                & JOB_LIMIT_PROCESS_MEMORY,
            0,
            "0 is no limit"
        );
    }

    #[test]
    fn low_label_images_are_refused_only_without_children() {
        let strict = mitigations(&ConfinementOptions::default());
        assert_ne!(strict & MITIGATION_IMAGE_LOAD_NO_LOW_LABEL, 0);
        assert_ne!(strict & MITIGATION_EXTENSION_POINT_DISABLE, 0);
        let loose = mitigations(&ConfinementOptions {
            allow_child_processes: true,
            ..ConfinementOptions::default()
        });
        assert_eq!(loose & MITIGATION_IMAGE_LOAD_NO_LOW_LABEL, 0);
        assert_ne!(loose & MITIGATION_IMAGE_LOAD_NO_REMOTE, 0);
    }

    #[test]
    fn arguments_are_quoted_for_the_c_runtime() {
        let args: Vec<OsString> = [
            "plain",
            "two words",
            "",
            r#"say "hi""#,
            r"C:\dir\",
            r"C:\dir with space\",
            r#"a\\"b"#,
        ]
        .map(Into::into)
        .to_vec();
        assert_eq!(
            command_line(Path::new(r"C:\Program Files\k\w.exe"), &args),
            r#""C:\Program Files\k\w.exe" plain "two words" "" "say \"hi\"" C:\dir\ "C:\dir with space\\" "a\\\\\"b""#
        );
    }

    #[test]
    fn the_environment_block_is_sorted_and_double_terminated() {
        let env: Vec<(OsString, OsString)> = [
            ("TMP", "t"),
            ("Path", "p"),
            ("SystemRoot", "s"),
            ("PATH", "q"),
        ]
        .map(|(k, v)| (k.into(), v.into()))
        .to_vec();
        let block = String::from_utf16(&env_block(&env)).unwrap();
        assert_eq!(block, "PATH=q\0SystemRoot=s\0TMP=t\0\0");
        assert_eq!(env_block(&[]), vec![0, 0]);
    }

    #[test]
    fn the_report_says_what_applied_and_never_claims_the_network() {
        let full = report(&Applied {
            restricted_token: true,
            low_integrity: true,
            job: Some(job_policy(&ConfinementOptions {
                memory_limit_mb: Some(1024),
                ..ConfinementOptions::default()
            })),
            ui_restricted: true,
        });
        assert!(full.is_confined() && !full.network_blocked(), "{full}");
        assert!(
            !full.filesystem,
            "Landlock's flag stays off: reads are not limited"
        );
        assert!(full.child_processes_denied && full.parent_death_signal && full.ui_restricted);
        assert_eq!(full.memory_limit, Some(1024 << 20));
        let text = full.to_string();
        for part in [
            "low integrity",
            "restricted token",
            "no child processes",
            "reads not limited",
            "network not blocked",
            "1024 MiB",
        ] {
            assert!(text.contains(part), "{text}");
        }

        let job_only = report(&Applied {
            job: Some(job_policy(&ConfinementOptions::default())),
            ..Applied::default()
        });
        assert!(
            !job_only.is_confined(),
            "a job object alone is not a sandbox"
        );
        assert!(job_only.to_string().starts_with("UNCONFINED"), "{job_only}");
    }

    #[test]
    fn the_refusal_names_the_escape_hatch() {
        let e = refusal(Path::new("w.exe"), "restricted token", &"access denied");
        assert!(
            e.contains("KRAKEN_ALLOW_UNCONFINED=1") && e.contains("restricted token"),
            "{e}"
        );
    }
}

//! The Windows sandbox from the outside: each test re-runs this test binary inside it.
//!
//! Wine runs the token, label and job calls but enforces neither integrity levels nor the job's
//! process limit, so under Wine the tests check that everything is set up and reported and skip
//! the assertions that only a real Windows can back (marked "real Windows" below; CI runs them on
//! windows-latest).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::AsyncReadExt;

use super::*;
use crate::log::LogSink;
use crate::sandbox::{ConfinementOptions, SpawnSpec};

const PROBE_TEST: &str = "sandbox::windows::tests::probe_child";
const SLEEPER_TEST: &str = "sandbox::windows::tests::sleeper_child";
const HOST_TEST: &str = "sandbox::windows::tests::host_child";

/// Whether this process runs under Wine (ntdll exports `wine_get_version` there).
fn under_wine() -> bool {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    let ntdll = wide_nul(OsStr::new("ntdll.dll"));
    // SAFETY: both calls only look up a loaded module and one of its exports.
    unsafe {
        let module = GetModuleHandleW(ntdll.as_ptr());
        !module.is_null() && GetProcAddress(module, c"wine_get_version".as_ptr().cast()).is_some()
    }
}

/// Under Wine, lets the setup past the integrity and label checks Wine cannot pass.
fn tolerate_wine() {
    if under_wine() {
        WINE_TOLERATED.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

fn harness_args(test: &str) -> Vec<OsString> {
    [
        "--exact",
        test,
        "--include-ignored",
        "--nocapture",
        "--test-threads=1",
    ]
    .map(Into::into)
    .to_vec()
}

fn base_env(tmp: &Path) -> Vec<(OsString, OsString)> {
    let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    vec![
        ("SystemRoot".into(), system_root),
        ("TEMP".into(), tmp.into()),
        ("TMP".into(), tmp.into()),
    ]
}

fn spec(test: &str, granted: &Path, env: Vec<(OsString, OsString)>) -> SpawnSpec {
    let exe = std::env::current_exe().unwrap();
    let mut all = base_env(granted);
    all.extend(env);
    SpawnSpec {
        program: exe.clone(),
        args: harness_args(test),
        env: all,
        cwd: granted.to_path_buf(),
        read_only: vec![exe],
        optional_read_only: vec![],
        proc_self_read: false,
        read_write: vec![granted.to_path_buf()],
        options: ConfinementOptions::default(),
    }
}

/// Everything the child wrote to stdout, up to its exit.
async fn output(mut stdout: WinStdout) -> String {
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(60), stdout.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).into_owned()
}

fn res<T>(r: std::io::Result<T>) -> Value {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.to_string().into(),
    }
}

/// Runs inside the sandbox: reports what it may do.
#[test]
#[ignore = "child of sandboxed_child_is_confined"]
fn probe_child() {
    let Some(granted) = std::env::var_os("KRAKEN_PROBE_GRANTED") else {
        return;
    };
    let outside = std::env::var_os("KRAKEN_PROBE_OUTSIDE").unwrap_or_default();
    let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let probe = serde_json::json!({
        "write_granted": res(std::fs::write(Path::new(&granted).join("inside"), b"x")),
        "mkdir_granted": res(std::fs::create_dir(Path::new(&granted).join("sub"))),
        "write_outside": res(std::fs::write(Path::new(&outside).join("outside"), b"x")),
        "spawn_child": res(std::process::Command::new(
            Path::new(&system_root).join(r"System32\cmd.exe"),
        )
        .args(["/c", "exit", "0"])
        .status()),
        "integrity_rid": process_integrity_rid(),
    });
    println!("WINPROBE {probe}");
}

/// Runs inside the sandbox: waits to be killed.
#[test]
#[ignore = "child of child_dies_with_its_host"]
fn sleeper_child() {
    if std::env::var_os("KRAKEN_SLEEPER").is_some() {
        std::thread::sleep(Duration::from_secs(120));
    }
}

/// Runs as a plain child of the test: starts a sandboxed sleeper, prints its pid and waits to be
/// killed, so the test can kill the host and watch the sleeper go.
#[test]
#[ignore = "child of child_dies_with_its_host"]
fn host_child() {
    let Some(dir) = std::env::var_os("KRAKEN_HOST_DIR") else {
        return;
    };
    tolerate_wine();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let spec = spec(
            SLEEPER_TEST,
            Path::new(&dir),
            vec![("KRAKEN_SLEEPER".into(), "1".into())],
        );
        let (sb, _out, _in) = WinSandbox::spawn(spec, &LogSink::default()).unwrap();
        println!("SLEEPER {}", sb.pid());
        tokio::time::sleep(Duration::from_secs(120)).await;
        drop(sb);
    });
}

fn alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
    // SAFETY: the handle is checked before use and closed once.
    unsafe {
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if h.is_null() {
            return false;
        }
        let r = WaitForSingleObject(h, 0);
        CloseHandle(h);
        r == WAIT_TIMEOUT
    }
}

fn gone_within(pid: u32, limit: Duration) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if !alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// The child runs restricted at Low integrity in its job: it writes the granted directory and
/// nothing else, cannot start a program, and the report says what applies (and that reads and the
/// network are open).
#[tokio::test(flavor = "multi_thread")]
async fn sandboxed_child_is_confined() {
    tolerate_wine();
    let granted = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spec = spec(
        PROBE_TEST,
        granted.path(),
        vec![
            ("KRAKEN_PROBE_GRANTED".into(), granted.path().into()),
            ("KRAKEN_PROBE_OUTSIDE".into(), outside.path().into()),
        ],
    );
    let log = LogSink::default();
    let (sb, stdout, _stdin) = WinSandbox::spawn(spec, &log).expect("spawn in the sandbox");
    let report = sb.report().clone();
    eprintln!("report: {report}");
    assert!(report.is_confined(), "{report}");
    assert!(report.restricted_token && report.low_integrity, "{report}");
    assert!(
        report.child_processes_denied && report.parent_death_signal,
        "{report}"
    );
    assert!(!report.filesystem && !report.network_blocked(), "{report}");
    let text = output(stdout).await;
    let line = text
        .lines()
        .find_map(|l| l.split_once("WINPROBE ").map(|(_, p)| p))
        .unwrap_or_else(|| panic!("no probe output: {text}; log: {:?}", log.lines()));
    let probe: Value = serde_json::from_str(line).unwrap();
    eprintln!("probe: {probe}");
    assert_eq!(probe["write_granted"], "ok", "{probe}");
    assert_eq!(probe["mkdir_granted"], "ok", "{probe}");
    if under_wine() {
        eprintln!("under Wine: integrity levels and the process limit are not enforced");
        return;
    }
    // real Windows
    assert_eq!(probe["integrity_rid"], 0x1000, "{probe}");
    assert_ne!(probe["write_outside"], "ok", "{probe}");
    assert!(!outside.path().join("outside").exists());
    assert_ne!(probe["spawn_child"], "ok", "{probe}");
}

/// Killing the host (the holder of the job handle) kills the sandboxed child.
#[test]
fn child_dies_with_its_host() {
    let dir = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut host = std::process::Command::new(exe)
        .args(harness_args(HOST_TEST))
        .env("KRAKEN_HOST_DIR", dir.path())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(host.stdout.take().unwrap());
    let mut pid = None;
    let mut line = String::new();
    while std::io::BufRead::read_line(&mut out, &mut line).unwrap() > 0 {
        if let Some((_, p)) = line.trim().split_once("SLEEPER ") {
            pid = p.parse::<u32>().ok();
            break;
        }
        line.clear();
    }
    let pid = pid.expect("the host printed the sleeper's pid");
    assert!(alive(pid), "the sleeper runs");
    host.kill().unwrap();
    let _ = host.wait();
    assert!(
        gone_within(pid, Duration::from_secs(10)),
        "the sleeper outlived its host"
    );
}

/// A sandbox that cannot be set up refuses with the escape hatch named, and with the escape
/// hatch the child runs, reported unconfined.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_setup_refuses_unless_unconfined_is_allowed() {
    tolerate_wine();
    let granted = tempfile::tempdir().unwrap();
    let missing: PathBuf = granted.path().join("does-not-exist");
    let mut s = spec(SLEEPER_TEST, granted.path(), vec![]);
    s.read_write.push(missing);
    let err = WinSandbox::spawn(s.clone(), &LogSink::default()).unwrap_err();
    let text = err.to_string();
    assert!(
        matches!(err, SidecarError::Confinement(_)) && text.contains("KRAKEN_ALLOW_UNCONFINED=1"),
        "{text}"
    );
    s.options.allow_unconfined = true;
    let (sb, stdout, _stdin) = WinSandbox::spawn(s, &LogSink::default()).expect("unconfined");
    assert!(!sb.report().is_confined(), "{}", sb.report());
    assert!(sb.report().parent_death_signal, "{}", sb.report());
    let _ = output(stdout).await;
}

#[test]
fn the_low_label_is_detected_after_granting() {
    let dir = tempfile::tempdir().unwrap();
    let path = wide_nul(dir.path().as_os_str());
    assert!(
        !has_low_label(&path),
        "a fresh temp directory has no Low label"
    );
    let granted = grant_low_write(dir.path());
    if under_wine() {
        eprintln!("under Wine: labels are not stored ({granted:?})");
        return;
    }
    granted.unwrap();
    // real Windows
    assert!(has_low_label(&path));
}

#[test]
fn local_constants_match_the_system_headers() {
    use windows_sys::Win32::System::JobObjects as J;
    assert_eq!(
        winpolicy::JOB_LIMIT_ACTIVE_PROCESS,
        J::JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    );
    assert_eq!(
        winpolicy::JOB_LIMIT_PROCESS_MEMORY,
        J::JOB_OBJECT_LIMIT_PROCESS_MEMORY
    );
    assert_eq!(
        winpolicy::JOB_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        J::JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
    );
    assert_eq!(
        winpolicy::JOB_LIMIT_KILL_ON_JOB_CLOSE,
        J::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    );
    assert_eq!(winpolicy::UI_LIMIT_DESKTOP, J::JOB_OBJECT_UILIMIT_DESKTOP);
    assert_eq!(
        winpolicy::UI_LIMIT_EXITWINDOWS,
        J::JOB_OBJECT_UILIMIT_EXITWINDOWS
    );
    assert_eq!(winpolicy::UI_LIMIT_HANDLES, J::JOB_OBJECT_UILIMIT_HANDLES);
    assert_eq!(
        winpolicy::UI_LIMIT_GLOBALATOMS,
        J::JOB_OBJECT_UILIMIT_GLOBALATOMS
    );
    assert_eq!(
        LOW_RID as i32,
        windows_sys::Win32::System::SystemServices::SECURITY_MANDATORY_LOW_RID
    );
    assert_eq!(
        winpolicy::SE_GROUP_INTEGRITY,
        windows_sys::Win32::System::SystemServices::SE_GROUP_INTEGRITY as u32
    );
}

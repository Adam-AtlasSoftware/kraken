//! The confined worker: confinement, the watchdog's hard deadline, crash recovery and hard
//! cancellation. Needs the native build and a spec tree like `native.rs`; skipped otherwise.
#![cfg(any(target_os = "linux", windows))]

use std::path::{Path, PathBuf};
use std::time::Duration;

use engine_native::{Isolation, NativeConfig, NativeEngine, WorkerOptions};
use kraken_engine::{
    CancellationToken, Decompiler, Engine, FunctionLister, Loader, LoaderSpec, Mutator, TypeStore,
};
use kraken_proto::{
    Anchor, CommentKind, Composite, ErrorCode, Field, Hex64, Locator, LogOp, PageRequest,
    Primitive, PrimitiveClass, TypeDef, TypeRef, VersionedLogOp,
};
use serde_json::Value;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn options() -> WorkerOptions {
    let mut o = WorkerOptions {
        test_hooks: true,
        request_timeout: Duration::from_secs(3),
        cancel_grace: Duration::from_millis(300),
        ..WorkerOptions::with_program(env!("CARGO_BIN_EXE_kraken-native-worker"))
    };
    // the sandbox is required: a host where it cannot be set up fails here rather than running
    // the worker unconfined. Wine cannot lower a token's integrity, so the sandbox refuses there
    // and the tests run the worker unconfined (in its job) to cover everything else.
    o.confinement.allow_unconfined = wine();
    o
}

fn wine() -> bool {
    #[cfg(windows)]
    {
        under_wine()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

async fn open(opts: WorkerOptions) -> Option<NativeEngine> {
    open_with(opts, None).await
}

async fn open_with(opts: WorkerOptions, state_dir: Option<&Path>) -> Option<NativeEngine> {
    let Some(mut c) = NativeConfig::discover() else {
        eprintln!("skipped: no Sleigh spec tree");
        return None;
    };
    if !NativeEngine::is_usable(&c) {
        eprintln!("skipped: engine-native-sys was built without the decompiler sources");
        return None;
    }
    c.isolation = Isolation::Worker(opts);
    c.state_dir = state_dir.map(Path::to_path_buf);
    let e = NativeEngine::new(c);
    e.open_binary(
        &root().join("corpus/bin/pie_list-O0"),
        &LoaderSpec::default(),
        &CancellationToken::new(),
    )
    .await
    .expect("open in the worker");
    Some(e)
}

fn record() -> TypeDef {
    TypeDef::Struct(Composite {
        name: "worker_rec".into(),
        size: 8,
        align: 4,
        fields: vec![Field {
            name: "id".into(),
            offset: 0,
            ty: TypeRef::Primitive(Primitive {
                class: PrimitiveClass::Int,
                size: 4,
                signed: true,
            }),
            bitfield: None,
        }],
    })
}

async fn alive(e: &NativeEngine) {
    let c = CancellationToken::new();
    let page = e
        .list_functions(&PageRequest::default(), &c)
        .await
        .expect("list after restart");
    assert!(!page.items.is_empty());
    let r = e
        .decompile(&Locator::ram(0x10124e), &c)
        .await
        .expect("decompile after restart");
    assert!(r.text.contains("cmp_id"), "{}", r.text);
}

#[cfg(target_os = "linux")]
fn gone(pid: u32) -> bool {
    for _ in 0..100 {
        if !Path::new(&format!("/proc/{pid}")).exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[cfg(windows)]
fn gone(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    // SAFETY: the handle is checked before use and closed once.
    unsafe {
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if h.is_null() {
            return true;
        }
        let r = WaitForSingleObject(h, 2000);
        CloseHandle(h);
        r == WAIT_OBJECT_0
    }
}

#[cfg(target_os = "linux")]
fn denied(probe: &Value, key: &str) {
    let v = probe[key].as_str().unwrap_or_default();
    assert_ne!(
        v, "ok",
        "{key} should be refused inside the worker: {probe}"
    );
    assert!(!v.is_empty(), "{key} missing from the probe: {probe}");
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
async fn windows_worker_has_a_scrubbed_environment_and_dies_with_its_engine() {
    let Some(e) = open(options()).await else {
        return;
    };
    assert!(e.is_isolated());
    let pid = e.worker_pid().expect("worker pid");
    assert_ne!(pid, std::process::id());
    let report = e.confinement().expect("report");
    assert!(report.parent_death_signal, "{report}");
    assert!(report.is_confined() || wine(), "{report}");
    let probe = e
        .worker_test_hook("test_probe", &CancellationToken::new())
        .await
        .expect("probe");
    assert_eq!(probe["write_tmp_home"], "ok", "{probe}");
    let mut env: Vec<String> = probe["env"]
        .as_array()
        .expect("env")
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_ascii_uppercase)
        // Wine adds its own variables and two system ones to every process it starts
        .filter(|k| !k.starts_with("WINE") && k != "PROCESSOR_ARCHITECTURE" && k != "SYSTEMDRIVE")
        .collect();
    env.sort_unstable();
    assert_eq!(
        env,
        ["PATH", "SYSTEMROOT", "TEMP", "TMP", "USERPROFILE"],
        "scrubbed environment"
    );
    drop(e);
    assert!(gone(pid), "the worker outlives its engine");
}

/// Whether the tests run under Wine, which runs the sandbox's calls but enforces neither
/// integrity levels nor the job's process limit.
#[cfg(windows)]
fn under_wine() -> bool {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
    // SAFETY: both calls only look up a loaded module and one of its exports.
    unsafe {
        let module = GetModuleHandleW(ntdll.as_ptr());
        !module.is_null() && GetProcAddress(module, c"wine_get_version".as_ptr().cast()).is_some()
    }
}

/// On Windows the worker runs in the sandbox by default (no `allow_unconfined`), decompiles a
/// PE, writes its state directory, and cannot write the user's profile or start a program. The
/// last two need a real Windows (CI's windows-latest); Wine does not enforce them.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
async fn windows_worker_is_confined_and_decompiles_a_pe() {
    let Some(mut c) = NativeConfig::discover() else {
        eprintln!("skipped: no Sleigh spec tree");
        return;
    };
    if !NativeEngine::is_usable(&c) {
        eprintln!("skipped: engine-native-sys was built without the decompiler sources");
        return;
    }
    let state = tempfile::tempdir().unwrap();
    c.isolation = Isolation::Worker(options());
    c.state_dir = Some(state.path().to_path_buf());
    let e = NativeEngine::new(c);
    let cancel = CancellationToken::new();
    e.open_binary(
        &root().join("corpus/pe/bin/switch_vm-x64-O0.exe"),
        &LoaderSpec::default(),
        &cancel,
    )
    .await
    .expect("open a PE in the sandboxed worker");
    let report = e.confinement().expect("report");
    eprintln!("confinement: {report}");
    if wine() {
        // the readback of the token's integrity fails under Wine: the report must say so
        assert!(!report.is_confined(), "{report}");
    } else {
        assert!(report.is_confined(), "{report}");
        assert!(
            report.restricted_token && report.low_integrity && report.child_processes_denied,
            "{report}"
        );
    }
    assert!(
        !report.network_blocked(),
        "the report never claims the network: {report}"
    );

    let functions = e
        .list_functions(&PageRequest::default(), &cancel)
        .await
        .expect("list");
    let main = functions
        .items
        .iter()
        .find(|f| f.name == "main")
        .or_else(|| functions.items.first())
        .expect("a function");
    let d = e
        .decompile(&main.locator, &cancel)
        .await
        .expect("decompile in the sandbox");
    assert!(d.text.contains('{'), "{}", d.text);

    // the state directory is writable: a saved edit lands there
    let Locator::Native { offset: at, .. } = &main.locator else {
        panic!("a native locator: {:?}", main.locator);
    };
    let at = at.0;
    let op = VersionedLogOp::new(LogOp::Rename {
        anchor: native(at),
        old_name: None,
        new_name: "sandboxed_name".into(),
    });
    e.apply(&op, &cancel).await.expect("apply");
    e.save(&cancel).await.expect("save");
    assert!(
        state.path().join("native-state.json").is_file(),
        "the worker could not write its state directory"
    );

    let profile = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .expect("USERPROFILE");
    let in_profile = profile.join(format!("kraken-sandbox-probe-{}", std::process::id()));
    let in_state = state.path().join("probe");
    let probe = e
        .worker_test_hook_with(
            "test_probe",
            serde_json::json!({ "write": [in_profile, in_state] }),
            &cancel,
        )
        .await
        .expect("probe");
    eprintln!("probe: {probe}");
    let write = |p: &Path| probe["write"][p.to_string_lossy().as_ref()].clone();
    assert_eq!(write(&in_state), "ok", "{probe}");
    if wine() {
        eprintln!("under Wine: integrity levels and the process limit are not enforced");
        let _ = std::fs::remove_file(&in_profile);
        return;
    }
    // real Windows
    assert_eq!(probe["integrity_rid"], 0x1000, "{probe}");
    assert_ne!(write(&in_profile), "ok", "{probe}");
    assert!(!in_profile.exists(), "the worker wrote the user's profile");
    assert_ne!(probe["write_outside_home"], "ok", "{probe}");
    assert_ne!(probe["spawn_child"], "ok", "{probe}");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn worker_is_confined() {
    let Some(e) = open(options()).await else {
        return;
    };
    assert!(e.is_isolated());
    let pid = e.worker_pid().expect("worker pid");
    assert_ne!(pid, std::process::id());
    let report = e.confinement().expect("report");
    assert!(report.is_confined(), "{report}");
    assert!(
        report.sockets_denied && report.network_blocked(),
        "{report}"
    );
    let probe = e
        .worker_test_hook("test_probe", &CancellationToken::new())
        .await
        .expect("probe");
    eprintln!("probe: {probe}");
    for key in [
        "tcp_connect",
        "tcp_bind",
        "udp_bind",
        "tcp6_bind",
        "unix_socket",
        "read_etc_passwd",
        "write_outside_home",
        "read_proc_stat",
    ] {
        denied(&probe, key);
    }
    // the memory figures are readable (and only those of /proc), so that discovery can wait for
    // memory
    assert_eq!(probe["read_meminfo"], "ok", "{probe}");
    assert_eq!(probe["write_tmp_home"], "ok", "{probe}");
    let mut env: Vec<&str> = probe["env"]
        .as_array()
        .expect("env")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    env.sort_unstable();
    assert_eq!(env, ["HOME", "LANG", "TMPDIR"], "scrubbed environment");
    drop(e);
    assert!(gone(pid), "the worker outlives its engine");
}

#[tokio::test(flavor = "multi_thread")]
async fn hard_deadline_kills_and_restarts_the_worker() {
    let Some(e) = open(WorkerOptions {
        request_timeout: Duration::from_millis(1500),
        ..options()
    })
    .await
    else {
        return;
    };
    let c = CancellationToken::new();
    e.define_type(record(), &c).await.expect("define");
    let first = e.worker_pid().expect("pid");
    let started = std::time::Instant::now();
    let err = e.worker_test_hook("test_hang", &c).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Timeout, "{err}");
    let d = err.details.clone().expect("details");
    assert_eq!(d["worker"], "killed", "{err:?}");
    assert_eq!(d["method"], "test_hang", "{err:?}");
    assert_eq!(d["deadline_ms"], 1500, "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(gone(first), "the hung worker was not killed");
    // the next request restarts the worker, re-opens the program and replays the types
    alive(&e).await;
    let second = e.worker_pid().expect("pid");
    assert_ne!(first, second);
    assert_eq!(e.worker_restarts(), 1);
    assert_eq!(
        e.get_type("worker_rec", &c).await.expect("replayed"),
        record()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn crash_is_reported_and_the_next_request_restarts() {
    let Some(e) = open(options()).await else {
        return;
    };
    let c = CancellationToken::new();
    let first = e.worker_pid().expect("pid");
    let err = e.worker_test_hook("test_crash", &c).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal, "{err}");
    let d = err.details.clone().expect("details");
    assert_eq!(d["worker"], "crashed", "{err:?}");
    assert_eq!(d["method"], "test_crash", "{err:?}");
    if cfg!(unix) {
        assert_eq!(d["signal"], libc_sigabrt(), "{err:?}");
        assert!(err.message.contains("signal"), "{err}");
    } else {
        assert!(d["exit_code"].is_i64(), "{err:?}");
        assert!(err.message.contains("exit"), "{err}");
    }
    alive(&e).await;
    assert_ne!(e.worker_pid(), Some(first));
    assert_eq!(e.worker_restarts(), 1);
    // and again: every crash costs one request
    let err = e.worker_test_hook("test_crash", &c).await.unwrap_err();
    assert_eq!(err.details.expect("details")["worker"], "crashed");
    alive(&e).await;
    assert_eq!(e.worker_restarts(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_that_does_not_stop_kills_the_worker() {
    let Some(e) = open(options()).await else {
        return;
    };
    let c = CancellationToken::new();
    let c2 = c.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        c2.cancel();
    });
    let err = e.worker_test_hook("test_hang", &c).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Cancelled, "{err}");
    assert_eq!(err.details.expect("details")["worker"], "killed");
    alive(&e).await;
    assert_eq!(e.worker_restarts(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_open_and_missing_worker_are_clean_errors() {
    let Some(mut c) = NativeConfig::discover() else {
        return;
    };
    c.isolation = Isolation::Worker(options());
    let e = NativeEngine::new(c.clone());
    let err = e
        .list_functions(&PageRequest::default(), &CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err}");
    assert_eq!(e.worker_pid(), None);

    c.isolation = Isolation::Worker(WorkerOptions::with_program("/nonexistent/worker"));
    let e = NativeEngine::new(c);
    let err = e
        .open_binary(
            &root().join("corpus/bin/pie_list-O0"),
            &LoaderSpec::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unsupported, "{err}");
    assert!(err.message.contains("does not exist"), "{err}");
}

fn libc_sigabrt() -> i32 {
    6
}

const CMP_ID: u64 = 0x10124e;

fn native(at: u64) -> Anchor {
    Anchor::Native {
        space: "ram".into(),
        offset: Hex64(at),
        fn_entry: Hex64(at),
        fn_hash: String::new(),
    }
}

fn rename(to: &str) -> VersionedLogOp {
    VersionedLogOp::new(LogOp::Rename {
        anchor: native(CMP_ID),
        old_name: None,
        new_name: to.into(),
    })
}

fn comment(text: &str) -> VersionedLogOp {
    VersionedLogOp::new(LogOp::SetComment {
        anchor: native(CMP_ID),
        comment_kind: CommentKind::Pre,
        old: None,
        new: Some(text.into()),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_type_stays_removed_after_a_crash() {
    let Some(e) = open(options()).await else {
        return;
    };
    let c = CancellationToken::new();
    e.define_type(record(), &c).await.expect("define");
    e.remove_type("worker_rec", &c).await.expect("remove");
    assert_eq!(
        e.remove_type("worker_rec", &c).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    e.worker_test_hook("test_crash", &c).await.unwrap_err();
    // the restart replays the definition and then the removal
    let stats = e.stats().await.expect("stats");
    assert_eq!(stats.replay_failed, 0);
    assert_eq!(
        e.get_type("worker_rec", &c).await.unwrap_err().code,
        ErrorCode::NotFound
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn edits_survive_a_crash_and_land_in_the_state_dir() {
    let state = tempfile::tempdir().expect("state dir");
    let Some(e) = open_with(options(), Some(state.path())).await else {
        return;
    };
    let c = CancellationToken::new();
    assert!(e.mutator().is_some());
    e.apply(&rename("by_id"), &c).await.expect("rename");
    let saved = e.save(&c).await.expect("save");
    // the program lives in the worker, so the worker wrote this
    assert!(state.path().join("native-state.json").is_file());
    // unsaved: a comment and a type, after the save
    e.apply(&comment("compares by id"), &c)
        .await
        .expect("comment");
    e.define_type(record(), &c).await.expect("define");
    assert_eq!(e.stats().await.expect("stats").edits, 3);
    // a rejected op is not recorded, so it is not replayed either
    let err = e
        .apply(&rename("has space"), &c)
        .await
        .expect_err("rejected");
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err:?}");

    let first = e.worker_pid().expect("pid");
    let err = e.worker_test_hook("test_crash", &c).await.unwrap_err();
    assert_eq!(err.details.expect("details")["worker"], "crashed");
    // the restart re-opens from native-state.json (the rename) and replays the rest once
    let f = e
        .get_function(&Locator::ram(CMP_ID), &c)
        .await
        .expect("cmp_id after restart");
    assert_ne!(e.worker_pid(), Some(first));
    assert_eq!(e.worker_restarts(), 1);
    assert_eq!(f.name, "by_id");
    let stats = e.stats().await.expect("stats");
    assert_eq!((stats.edits, stats.replay_failed), (3, 0));
    assert_eq!(e.get_type("worker_rec", &c).await.expect("type"), record());
    let text = e
        .decompile(&Locator::ram(CMP_ID), &c)
        .await
        .expect("decompile")
        .text;
    assert!(text.contains("compares by id"), "{text}");
    let mark = e.save(&c).await.expect("save again");
    assert_ne!(saved, mark);

    // a crash after the save replays nothing on top of the state file
    e.worker_test_hook("test_crash", &c).await.unwrap_err();
    let stats = e.stats().await.expect("stats after the second restart");
    assert_eq!((stats.edits, stats.replay_failed), (3, 0));
    assert_eq!(e.save(&c).await.expect("same watermark"), mark);
    assert_eq!(
        e.current_checkpoint(&c).await.expect("checkpoint"),
        Some(mark.clone())
    );
    drop(e);

    // a fresh engine over the same directory has everything
    let Some(e) = open_with(options(), Some(state.path())).await else {
        return;
    };
    let stats = e.stats().await.expect("stats");
    assert_eq!((stats.edits, stats.replay_failed), (3, 0));
    // what it loaded is named by the checkpoint the save returned (the host compares the two)
    assert_eq!(
        e.current_checkpoint(&c).await.expect("checkpoint"),
        Some(mark)
    );
    assert_eq!(
        e.get_function(&Locator::ram(CMP_ID), &c)
            .await
            .expect("cmp_id")
            .name,
        "by_id"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn progress_does_not_extend_the_overall_cap() {
    let Some(e) = open(options()).await else {
        return;
    };
    let c = CancellationToken::new();
    let first = e.worker_pid().expect("pid");
    let started = std::time::Instant::now();
    let err = e
        .worker_test_progress(
            "test_chatter",
            Duration::from_secs(2),
            Some(Duration::from_millis(1200)),
            &c,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Timeout, "{err}");
    let d = err.details.clone().expect("details");
    assert_eq!(d["reason"], "total_limit", "{err:?}");
    assert_eq!(d["total_ms"], 1200, "{err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "cap not enforced"
    );
    assert!(gone(first));
    alive(&e).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn silent_worker_is_killed_at_the_idle_limit_not_the_cap() {
    let Some(e) = open(options()).await else {
        return;
    };
    let c = CancellationToken::new();
    let started = std::time::Instant::now();
    let err = e
        .worker_test_progress(
            "test_hang",
            Duration::from_millis(800),
            Some(Duration::from_secs(600)),
            &c,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Timeout, "{err}");
    let d = err.details.clone().expect("details");
    assert_eq!(d["reason"], "idle", "{err:?}");
    assert_eq!(d["deadline_ms"], 800, "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
    alive(&e).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_quiet_step_outlives_the_idle_limit_and_ends_at_the_cap() {
    let Some(e) = open(options()).await else {
        return;
    };
    let c = CancellationToken::new();
    let started = std::time::Instant::now();
    let err = e
        .worker_test_quiet(
            "test_hang",
            Duration::from_millis(200),
            Some(Duration::from_millis(1500)),
            &c,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Timeout, "{err}");
    assert_eq!(err.details.expect("details")["reason"], "total_limit");
    assert!(started.elapsed() >= Duration::from_millis(1400));
    alive(&e).await;
}

#[test]
fn explicit_caps_replace_the_scaled_ones() {
    let o = WorkerOptions {
        open_cap: Some(Duration::from_secs(5)),
        analyze_cap: Some(Duration::from_secs(9)),
        ..WorkerOptions::default()
    };
    assert_eq!(o.total_cap(false, 1 << 30), Duration::from_secs(5));
    assert_eq!(o.total_cap(true, 1 << 30), Duration::from_secs(9));
}

#[test]
fn overall_cap_scales_with_the_binary() {
    let o = WorkerOptions::default();
    assert_eq!(o.total_cap(false, 0), o.open_timeout);
    let big = o.total_cap(false, 100 << 20);
    assert_eq!(big, o.open_timeout + o.timeout_per_mib * 100);
    assert!(o.total_cap(true, 1) > o.analyze_timeout);
    assert!(o.open_idle_timeout < o.open_timeout);
}

#[tokio::test(flavor = "multi_thread")]
async fn local_names_survive_a_crash() {
    const PARSE_NUMBER: u64 = 1_053_079;
    let state = tempfile::tempdir().expect("state dir");
    let Some(mut c) = NativeConfig::discover() else {
        eprintln!("skipped: no Sleigh spec tree");
        return;
    };
    if !NativeEngine::is_usable(&c) {
        eprintln!("skipped: engine-native-sys was built without the decompiler sources");
        return;
    }
    c.isolation = Isolation::Worker(options());
    c.state_dir = Some(state.path().to_path_buf());
    let e = NativeEngine::new(c);
    let cancel = CancellationToken::new();
    e.open_binary(
        &root().join("corpus/bin/stripped_calc-O0"),
        &LoaderSpec::default(),
        &cancel,
    )
    .await
    .expect("open in the worker");
    let op = VersionedLogOp::new(LogOp::SetLocal {
        anchor: native(PARSE_NUMBER),
        storage: "stack:0xfffffffffffffff0".into(),
        old: None,
        new: Some(kraken_proto::LocalSpec {
            name: Some("total".into()),
            ty: None,
        }),
    });
    e.apply(&op, &cancel).await.expect("set local");
    // not saved: the restart replays it on top of the state file
    e.worker_test_hook("test_crash", &cancel).await.unwrap_err();
    let text = e
        .decompile(&Locator::ram(PARSE_NUMBER), &cancel)
        .await
        .expect("decompile after the restart")
        .text;
    assert_eq!(e.worker_restarts(), 1);
    assert!(text.contains("long total;"), "{text}");
    assert_eq!(e.stats().await.expect("stats").replay_failed, 0);
}

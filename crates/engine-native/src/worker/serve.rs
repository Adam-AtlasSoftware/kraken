//! The worker side: serves an [`InProcessEngine`] over the protocol socketpair on fd 0 (on
//! Windows over the stdin and stdout pipes).
//!
//! Requests carry an `op` number chosen by the parent; `cancel {op}` fires that request's
//! cancellation token. Each request runs on its own task, so cheap queries are answered while a
//! decompile runs (decompiles themselves stay serialized in the engine). The worker exits when
//! the parent closes the channel.

use std::collections::HashMap;
use std::io;
#[cfg(unix)]
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use kraken_engine::{
    AnalyzeRequest, Analyzer, Decompiler, DisasmRequest, Disassembler, FlowGraph, FunctionLister,
    JumpTables, MemoryReader, Mutator, OpenReporter, StringLister, StringsRequest, SymbolLister,
    TypeStore, XrefProvider, XrefRequest,
};
use kraken_proto::{
    ErrorCode, Locator, OpenUpdate, PageRequest, ProtoError, TypeDef, VersionedLogOp,
};
use kraken_sidecar::rpc::{read_frame, write_frame};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{CORE_DUMPS_ARG, OpenParams, TEST_HOOKS_ARG, WirePcodeOp, rpc_error};
use crate::engine::{InProcessEngine, NativeConfig};
use crate::worker::Isolation;

struct State {
    engine: Mutex<Option<Arc<InProcessEngine>>>,
    ops: Mutex<HashMap<u64, CancellationToken>>,
    out: mpsc::UnboundedSender<Vec<u8>>,
    hooks: bool,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl State {
    fn send(&self, msg: &Value) {
        if let Ok(body) = serde_json::to_vec(msg) {
            let _ = self.out.send(body);
        }
    }

    fn engine(&self) -> Result<Arc<InProcessEngine>, ProtoError> {
        lock(&self.engine)
            .clone()
            .ok_or_else(|| ProtoError::new(ErrorCode::InvalidArgument, "no binary is open"))
    }
}

/// Entry point of `kraken-native-worker`; returns the process exit code.
pub fn main() -> i32 {
    let hooks = std::env::args().any(|a| a == TEST_HOOKS_ARG);
    if !std::env::args().any(|a| a == CORE_DUMPS_ARG) {
        no_core_dumps();
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("kraken-native-worker: cannot start the runtime: {e}");
            return 2;
        }
    };
    match rt.block_on(serve(hooks)) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("kraken-native-worker: {e}");
            1
        }
    }
}

/// The protocol channel: the socketpair on fd 0.
#[cfg(unix)]
fn channel() -> io::Result<(
    tokio::net::unix::OwnedReadHalf,
    tokio::net::unix::OwnedWriteHalf,
)> {
    let fd = io::stdin().as_fd().try_clone_to_owned()?;
    let channel = std::os::unix::net::UnixStream::from(fd);
    channel.set_nonblocking(true)?;
    Ok(tokio::net::UnixStream::from_std(channel)?.into_split())
}

/// The protocol channel: the stdin and stdout pipes, each as its own file so a read waiting for
/// the parent never holds up a write. Standard output is then pointed at standard error, so a
/// stray print cannot corrupt a frame.
#[cfg(windows)]
fn channel() -> io::Result<(tokio::fs::File, tokio::fs::File)> {
    use std::os::windows::io::AsHandle;
    let input = io::stdin().as_handle().try_clone_to_owned()?;
    let output = io::stdout().as_handle().try_clone_to_owned()?;
    redirect_stdout_to_stderr();
    Ok((
        tokio::fs::File::from_std(std::fs::File::from(input)),
        tokio::fs::File::from_std(std::fs::File::from(output)),
    ))
}

#[cfg(windows)]
fn redirect_stdout_to_stderr() {
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
    };
    // SAFETY: both calls only read or replace entries of the process's standard handle table.
    unsafe {
        let err = GetStdHandle(STD_ERROR_HANDLE);
        if !err.is_null() {
            SetStdHandle(STD_OUTPUT_HANDLE, err);
        }
    }
}

/// Marks the process non-dumpable, so a crash ends it at once instead of after a core dump (on
/// Windows: without the error reporting dialog, which would keep it alive until dismissed).
fn no_core_dumps() {
    #[cfg(target_os = "linux")]
    // SAFETY: PR_SET_DUMPABLE only changes a flag of the calling process.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
        };
        // SAFETY: SetErrorMode only changes the error mode flags of the calling process.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
        }
    }
}

async fn serve(hooks: bool) -> io::Result<()> {
    let (mut reader, mut writer) = channel()?;
    let (out, mut frames) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer_task = tokio::spawn(async move {
        while let Some(body) = frames.recv().await {
            if write_frame(&mut writer, &body).await.is_err() {
                break;
            }
        }
    });
    let state = Arc::new(State {
        engine: Mutex::new(None),
        ops: Mutex::new(HashMap::new()),
        out,
        hooks,
    });
    state.send(&json!({
        "jsonrpc": "2.0",
        "method": "ready",
        "params": {"ghidra_version": "12.2", "init_ms": 0},
    }));
    while let Some(body) = read_frame(&mut reader).await? {
        let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
            eprintln!("kraken-native-worker: ignoring a frame that is not JSON");
            continue;
        };
        let (Some(id), Some(method)) = (
            msg.get("id").cloned(),
            msg.get("method")
                .and_then(Value::as_str)
                .map(str::to_string),
        ) else {
            continue;
        };
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        let state = state.clone();
        tokio::spawn(async move {
            let op = params.get("op").and_then(Value::as_u64);
            let token = CancellationToken::new();
            if let Some(op) = op {
                lock(&state.ops).insert(op, token.clone());
            }
            let r = handle(&state, &method, &params, &token).await;
            if let Some(op) = op {
                lock(&state.ops).remove(&op);
            }
            let reply = match r {
                Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
                Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": rpc_error(&e)}),
            };
            state.send(&reply);
        });
    }
    // the parent closed the channel: drop everything and leave
    drop(state);
    writer_task.abort();
    Ok(())
}

fn arg<T: DeserializeOwned>(params: &Value, key: &str) -> Result<T, ProtoError> {
    let v = params.get(key).cloned().unwrap_or(Value::Null);
    serde_json::from_value(v).map_err(|e| {
        ProtoError::new(
            ErrorCode::InvalidArgument,
            format!("bad parameter `{key}`: {e}"),
        )
    })
}

fn page(params: &Value) -> Result<PageRequest, ProtoError> {
    arg(params, "page")
}

fn out<T: Serialize>(v: T) -> Result<Value, ProtoError> {
    serde_json::to_value(v)
        .map_err(|e| ProtoError::new(ErrorCode::Internal, format!("cannot encode a result: {e}")))
}

async fn handle(
    state: &State,
    method: &str,
    params: &Value,
    c: &CancellationToken,
) -> Result<Value, ProtoError> {
    match method {
        "cancel" => {
            let op: u64 = arg(params, "target")?;
            if let Some(t) = lock(&state.ops).get(&op) {
                t.cancel();
            }
            Ok(Value::Null)
        }
        "open" => {
            let p: OpenParams = arg(params, "open")?;
            let config = NativeConfig {
                spec_root: p.spec_root,
                use_symbols: p.use_symbols,
                decompile_timeout: p.decompile_timeout_ms.map(Duration::from_millis),
                isolation: Isolation::InProcess,
                state_dir: p.state_dir,
                discovery_threads: p.threads,
            };
            let engine = Arc::new(InProcessEngine::new(config));
            // a first open of a big binary can take minutes; the progress tells the parent's
            // watchdog that the worker is alive
            let report: Option<OpenReporter> =
                params.get("job_id").and_then(Value::as_str).map(|job_id| {
                    let job_id = job_id.to_string();
                    let out = state.out.clone();
                    Arc::new(move |u: OpenUpdate| {
                        let msg = json!({
                            "jsonrpc": "2.0",
                            "method": "progress",
                            "params": {
                                "job_id": job_id,
                                "stage": "load",
                                "done": u.found.unwrap_or(0),
                                "total": u.found.unwrap_or(0) + u.queued.unwrap_or(0),
                                "message": u.message,
                                "detail": u,
                            },
                        });
                        if let Ok(body) = serde_json::to_vec(&msg) {
                            let _ = out.send(body);
                        }
                    }) as OpenReporter
                });
            let info = engine.open_reporting(&p.path, &p.spec, c, report).await?;
            *lock(&state.engine) = Some(engine);
            out(info)
        }
        "test_chatter" if state.hooks => {
            // reports progress forever and never finishes
            let job_id = params["job_id"].as_str().unwrap_or_default().to_string();
            loop {
                let msg = json!({"jsonrpc": "2.0", "method": "progress", "params": {
                    "job_id": job_id, "stage": "load", "done": 0, "total": 0, "message": "busy"}});
                if let Ok(body) = serde_json::to_vec(&msg) {
                    let _ = state.out.send(body);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        "test_hang" | "test_crash" | "test_probe" if state.hooks => test_hook(method, params).await,
        _ => {
            let e = state.engine()?;
            dispatch(state, &e, method, params, c).await
        }
    }
}

async fn dispatch(
    state: &State,
    e: &InProcessEngine,
    method: &str,
    params: &Value,
    c: &CancellationToken,
) -> Result<Value, ProtoError> {
    match method {
        "list_functions" => out(e.list_functions(&page(params)?, c).await?),
        "get_function" => out(e
            .get_function(&arg::<Locator>(params, "locator")?, c)
            .await?),
        "decompile" => out(e.decompile(&arg::<Locator>(params, "locator")?, c).await?),
        "memory_map" => out(e.memory_map(c).await?),
        "read_bytes" => out(e
            .read_bytes(&arg::<Locator>(params, "start")?, arg(params, "length")?, c)
            .await?),
        "disassemble" => out(e
            .disassemble(&arg::<DisasmRequest>(params, "req")?, &page(params)?, c)
            .await?),
        "asm_context" => out(e.asm_context(arg(params, "at")?)?),
        "asm_run" => out(e.asm_run(arg(params, "at")?, &arg::<String>(params, "text")?)?),
        "asm_finish" => out(e.asm_finish(arg(params, "at")?, arg(params, "lines")?)?),
        "xrefs" => out(e
            .xrefs(&arg::<XrefRequest>(params, "req")?, &page(params)?, c)
            .await?),
        "jump_tables" => out(e.list_jump_tables(&page(params)?, c).await?),
        "cfg" => out(e.cfg(&arg::<Locator>(params, "function")?, c).await?),
        "strings" => out(e
            .strings(&arg::<StringsRequest>(params, "req")?, &page(params)?, c)
            .await?),
        "imports" => out(e.imports(&page(params)?, c).await?),
        "exports" => out(e.exports(&page(params)?, c).await?),
        "get_type" => out(e.get_type(&arg::<String>(params, "name")?, c).await?),
        "define_type" => out(e.define_type(arg::<TypeDef>(params, "def")?, c).await?),
        "remove_type" => out(e.remove_type(&arg::<String>(params, "name")?, c).await?),
        "list_types" => out(e.list_types(&page(params)?, c).await?),
        "apply" => {
            let op: VersionedLogOp = arg(params, "log_op")?;
            e.apply(&op, c)
                .await
                .map_err(|r| ProtoError::new(r.code, r.reason))?;
            Ok(Value::Null)
        }
        "save" => out(e.save(c).await?),
        "checkpoint" => out(e.current_checkpoint(c).await?),
        "stats" => out(e.stats()?),
        "lift" => {
            let ops = e.lift(arg(params, "start")?, arg(params, "end")?)?;
            out(ops.into_iter().map(WirePcodeOp::from).collect::<Vec<_>>())
        }
        "analyze" => {
            let job_id: String = arg(params, "job_id")?;
            let req: AnalyzeRequest = arg(params, "req")?;
            let mut job = e.analyze(req, c.clone()).await?;
            while let Some(p) = job.next_progress().await {
                state.send(&json!({
                    "jsonrpc": "2.0",
                    "method": "progress",
                    "params": {
                        "job_id": job_id,
                        "stage": p.stage,
                        "done": p.done,
                        "total": p.total,
                        "message": p.message,
                    },
                }));
            }
            out(job.wait().await?)
        }
        other => Err(ProtoError::new(
            ErrorCode::Unsupported,
            format!("the native worker has no method `{other}`"),
        )),
    }
}

/// Test-only behaviour, enabled by `--test-hooks`.
async fn test_hook(method: &str, params: &Value) -> Result<Value, ProtoError> {
    match method {
        // a decompile stuck in one long action: never answers and ignores cancellation
        "test_hang" => std::future::pending().await,
        "test_crash" => std::process::abort(),
        _ => Ok(probe(params)),
    }
}

/// What the confinement lets this process do. `params.write` lists further files to try to
/// create (the test passes places the sandbox must keep the worker out of).
fn probe(params: &Value) -> Value {
    fn res<T>(r: io::Result<T>) -> Value {
        match r {
            Ok(_) => json!("ok"),
            Err(e) => json!(e.to_string()),
        }
    }
    let tmp = std::env::temp_dir();
    let mut probe = json!({
        "tcp_connect": res(std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
            Duration::from_millis(200),
        )),
        "tcp_bind": res(std::net::TcpListener::bind("127.0.0.1:0")),
        "udp_bind": res(std::net::UdpSocket::bind("127.0.0.1:0")),
        "tcp6_bind": res(std::net::TcpListener::bind("[::1]:0")),
        "read_etc_passwd": res(std::fs::read("/etc/passwd")),
        // the one /proc file discovery reads, to see how much memory is free
        "read_meminfo": res(std::fs::read_to_string("/proc/meminfo")),
        "read_proc_stat": res(std::fs::read("/proc/stat")),
        "write_tmp_home": res(std::fs::write(tmp.join("probe"), b"x")),
        // the directory holding the worker's home is not granted
        "write_outside_home": res(std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .and_then(|h| h.parent().map(|p| p.join("kraken-probe-outside")))
            .ok_or_else(|| io::Error::other("no HOME"))
            .and_then(|p| std::fs::write(p, b"x"))),
        "env": std::env::vars_os()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
    });
    probe["write"] = params["write"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|p| (p.to_string(), res(std::fs::write(p, b"x"))))
        .collect::<serde_json::Map<_, _>>()
        .into();
    #[cfg(unix)]
    {
        probe["unix_socket"] = res(std::os::unix::net::UnixDatagram::unbound());
        probe["unix_pair"] = res(std::os::unix::net::UnixStream::pair());
    }
    #[cfg(windows)]
    {
        // the home's parent (the temp directory) has no Low label
        probe["write_outside_home"] = res(std::env::var_os("USERPROFILE")
            .map(std::path::PathBuf::from)
            .and_then(|h| h.parent().map(|p| p.join("kraken-probe-outside")))
            .ok_or_else(|| io::Error::other("no USERPROFILE"))
            .and_then(|p| std::fs::write(p, b"x")));
        let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        probe["spawn_child"] = res(std::process::Command::new(
            std::path::Path::new(&system_root).join(r"System32\cmd.exe"),
        )
        .args(["/c", "exit", "0"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status());
        probe["integrity_rid"] = json!(kraken_sidecar::sandbox::process_integrity_rid());
    }
    probe
}

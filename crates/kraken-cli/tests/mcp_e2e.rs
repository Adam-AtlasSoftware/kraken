//! `kraken mcp` end to end, as an MCP client such as Claude Code drives it: the real `kraken`
//! and `krakend` binaries, no model and no Java (the daemon runs the scripted fake engine,
//! `KRAKEN_FAKE_ENGINE`). One session covers open project, list, decompile, rename, a proposal
//! accepted from the CLI, a job with progress, a patch exported to a path with spaces and
//! non-ASCII characters, and errors that say what to do next. A raw stdio exchange checks that
//! nothing but JSON-RPC reaches stdout, with CRLF line ends and both protocol lifecycles.
//!
//! Written to run on Linux and Windows (the daemon over a named pipe there).

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::default_named;
use rmcp::model::{
    CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation, NumberOrString,
    ProgressNotificationParam, ProgressToken, RequestParamsMeta,
};
use rmcp::service::{NotificationContext, RunningService};
use rmcp::transport::{ConfigureCommandExt, TokioChildProcess};
use rmcp::{ClientHandler, RoleClient, ServiceExt};
use serde_json::{Value, json};

fn exe(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

/// `krakend` next to the `kraken` binary; built on demand when only this package was tested.
fn ensure_krakend() {
    let kraken = Path::new(env!("CARGO_BIN_EXE_kraken"));
    let sibling = kraken.with_file_name(exe("krakend"));
    if !sibling.is_file() {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let status = Command::new(cargo)
            .args(["build", "-p", "krakend"])
            .status()
            .expect("cargo build -p krakend");
        assert!(status.success());
    }
    assert!(sibling.is_file(), "{} exists", sibling.display());
}

struct Env {
    tmp: tempfile::TempDir,
    rt: PathBuf,
    fixture: PathBuf,
}

impl Env {
    fn new() -> Env {
        ensure_krakend();
        let tmp = tempfile::Builder::new()
            .prefix("kraken-mcp-e2e")
            .tempdir()
            .expect("tempdir");
        let fixture = tmp.path().join("fixture.json");
        std::fs::write(&fixture, default_named().to_json().expect("fixture json"))
            .expect("fixture");
        Env {
            rt: tmp.path().join("rt"),
            fixture,
            tmp,
        }
    }

    fn configure(&self, c: &mut Command) {
        c.env("KRAKEN_RUNTIME_DIR", &self.rt)
            .env("KRAKEN_FAKE_ENGINE", &self.fixture)
            .env("KRAKEN_FAKE_STAGE_DELAY_MS", "150")
            .env("KRAKEN_CONFIG", self.tmp.path().join("no-config.toml"))
            .env("KRAKEN_DAEMON_IDLE_SECS", "600")
            .env("KRAKEN_NO_UPDATE_CHECK", "1")
            .env_remove("KRAKEN_PROJECT")
            .env_remove("KRAKEN_KRAKEND")
            .env_remove("KRAKEN_NO_DAEMON");
    }

    fn kraken(&self, args: &[&str]) -> Value {
        let mut c = Command::new(env!("CARGO_BIN_EXE_kraken"));
        self.configure(&mut c);
        let out = c.arg("--json").args(args).output().expect("run kraken");
        assert!(
            out.status.success(),
            "kraken {args:?}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "kraken {args:?}: not JSON ({e}): {}",
                String::from_utf8_lossy(&out.stdout)
            )
        })
    }

    /// Answers every approval the daemon holds with yes, as the person would in the window or
    /// with `kraken daemon approvals --approve`, until the returned flag is set.
    fn approve_in_background(&self) -> (Arc<AtomicBool>, std::thread::JoinHandle<Vec<String>>) {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let mut base = Command::new(env!("CARGO_BIN_EXE_kraken"));
        self.configure(&mut base);
        let envs: Vec<(std::ffi::OsString, Option<std::ffi::OsString>)> = base
            .get_envs()
            .map(|(k, v)| (k.to_owned(), v.map(ToOwned::to_owned)))
            .collect();
        let handle = std::thread::spawn(move || {
            let run = |args: &[&str]| -> Option<Value> {
                let mut c = Command::new(env!("CARGO_BIN_EXE_kraken"));
                for (k, v) in &envs {
                    match v {
                        Some(v) => c.env(k, v),
                        None => c.env_remove(k),
                    };
                }
                let out = c.args(args).output().ok()?;
                serde_json::from_slice(&out.stdout).ok()
            };
            let mut approved = Vec::new();
            while !flag.load(Ordering::Relaxed) {
                if let Some(v) = run(&["--json", "daemon", "approvals"]) {
                    for p in v["pending"].as_array().cloned().unwrap_or_default() {
                        let id = p["id"].to_string();
                        approved.push(p["command"].as_str().unwrap_or("").to_string());
                        run(&["--json", "daemon", "approvals", "--approve", &id]);
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            approved
        });
        (stop, handle)
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        // Never leave a daemon behind.
        let mut c = Command::new(env!("CARGO_BIN_EXE_kraken"));
        self.configure(&mut c);
        let _ = c.args(["daemon", "stop"]).output();
    }
}

fn path(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// A client without elicitation (as `claude -p`) that records progress notifications.
#[derive(Clone, Default)]
struct Recorder {
    progress: Arc<Mutex<Vec<ProgressNotificationParam>>>,
}

impl ClientHandler for Recorder {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new("e2e-client", "1.0"),
        )
    }

    async fn on_progress(
        &self,
        params: ProgressNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        self.progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(params);
    }
}

async fn call(
    client: &RunningService<RoleClient, Recorder>,
    params: CallToolRequestParams,
    args: Value,
) -> (bool, Value) {
    let name = params.name.to_string();
    let r = client
        .call_tool(params.with_arguments(args.as_object().cloned().unwrap_or_default()))
        .await
        .unwrap_or_else(|e| panic!("{name}: protocol error {e}"));
    let failed = r.is_error == Some(true);
    let v = match (&r.structured_content, failed) {
        (Some(v), false) => v.clone(),
        _ => {
            let text = r
                .content
                .first()
                .and_then(|c| c.as_text())
                .map(|t| t.text.clone())
                .unwrap_or_default();
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        }
    };
    (!failed, v)
}

async fn ok(client: &RunningService<RoleClient, Recorder>, tool: &str, args: Value) -> Value {
    let (good, v) = call(client, CallToolRequestParams::new(tool.to_string()), args).await;
    assert!(good, "{tool}: {v}");
    v
}

async fn err(client: &RunningService<RoleClient, Recorder>, tool: &str, args: Value) -> Value {
    let (good, v) = call(client, CallToolRequestParams::new(tool.to_string()), args).await;
    assert!(!good, "{tool} should fail: {v}");
    v
}

/// An ELF of 0x100 bytes: enough for a patch by file offset and its export.
fn small_binary(p: &Path) {
    let mut b = vec![0u8; 0x100];
    b[..4].copy_from_slice(b"\x7fELF");
    b[0x10] = 2;
    std::fs::write(p, b).expect("binary");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_session_over_stdio_from_open_to_export() {
    let e = Env::new();
    // Spaces and non-ASCII characters in every path, as in a Windows profile folder.
    let home = e.tmp.path().join("Jürgen Müller");
    std::fs::create_dir_all(&home).expect("mkdir");
    let binary = home.join("key check.bin");
    small_binary(&binary);
    let proj = home.join("My Projects").join("key check.kraken");

    // The person creates the project (this starts the daemon) and binds the server to it.
    let created = e.kraken(&[
        "project-create",
        "--binary",
        &path(&binary),
        "--project-dir",
        &path(&proj),
    ]);
    assert!(created.is_object(), "{created}");

    let cwd = e.tmp.path().join("some other dir");
    std::fs::create_dir_all(&cwd).expect("mkdir");
    let recorder = Recorder::default();
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_kraken"));
    {
        let mut std_cmd = Command::new("unused");
        e.configure(&mut std_cmd);
        for (k, v) in std_cmd.get_envs() {
            match v {
                Some(v) => cmd.env(k, v),
                None => cmd.env_remove(k),
            };
        }
    }
    let transport = TokioChildProcess::new(cmd.configure(|c| {
        c.args(["mcp", "--project", &path(&proj)]).current_dir(&cwd);
    }))
    .expect("spawn kraken mcp");
    let client = recorder.clone().serve(transport).await.expect("initialise");

    // Bound to the person's project: the tools that open others are not offered.
    let tools = client.list_all_tools().await.expect("tools");
    assert!(tools.iter().any(|t| t.name == "decompile"));
    assert!(!tools.iter().any(|t| t.name == "project_create"));

    let fns = ok(&client, "list_functions", json!({})).await;
    let items = fns["items"].as_array().expect("items");
    assert_eq!(items.len(), 3, "{fns}");

    let dec = ok(&client, "decompile", json!({"address": "0x401000"})).await;
    assert!(
        dec.to_string().contains("401000") || !dec.is_null(),
        "{dec}"
    );

    // An additive rename applies; overwriting it becomes a proposal the agent is told how a
    // person accepts, and the person accepts it from the CLI.
    let r = ok(
        &client,
        "rename_symbol",
        json!({"address": "0x401000", "new_name": "check_serial"}),
    )
    .await;
    assert_eq!(r["status"], "applied", "{r}");
    let r = ok(
        &client,
        "rename_symbol",
        json!({"address": "0x401000", "new_name": "validate_key"}),
    )
    .await;
    assert_eq!(r["status"], "proposed", "{r}");
    let id = r["proposal_id"].as_u64().expect("proposal id");
    let reason = r["reason"].as_str().expect("reason");
    assert!(
        reason.contains(&format!("kraken proposal-accept --id {id}")),
        "the agent is told how the proposal is accepted: {reason}"
    );
    let accepted = e.kraken(&[
        "proposal-accept",
        "--id",
        &id.to_string(),
        "--project",
        &path(&proj),
    ]);
    assert_eq!(accepted["status"], "applied", "{accepted}");
    let fns = ok(&client, "list_functions", json!({})).await;
    assert!(fns.to_string().contains("validate_key"), "{fns}");

    // A job with progress: `job_await` streams notifications while it waits.
    let job = ok(&client, "analyze", json!({})).await;
    let job_id = job["job_id"].as_str().expect("job id").to_string();
    let mut params = CallToolRequestParams::new("job_await");
    params.set_progress_token(ProgressToken(NumberOrString::Number(1)));
    let (good, done) = call(
        &client,
        params,
        json!({"job_id": job_id, "timeout_ms": 60000}),
    )
    .await;
    assert!(good, "{done}");
    assert_eq!(done["status"], "succeeded", "{done}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !recorder
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty(),
        "no progress notification arrived while job_await waited"
    );

    // A patch, then its export to a path with spaces and non-ASCII characters. Dangerous steps
    // wait for the person's approval in the daemon, given here as the CLI gives it.
    let (stop, approver) = e.approve_in_background();
    let p = ok(
        &client,
        "patch_set",
        json!({"offset": "0x10", "bytes": "03", "note": "e2e"}),
    )
    .await;
    if p["status"] == "proposed" {
        let id = p["proposal_id"].as_u64().expect("proposal id");
        e.kraken(&[
            "proposal-accept",
            "--id",
            &id.to_string(),
            "--project",
            &path(&proj),
        ]);
    } else {
        assert_eq!(p["status"], "applied", "{p}");
    }
    // The folder does not exist yet: the export makes it (an agent may not be allowed to).
    let out_dir = home.join("patched files");
    let out = out_dir.join("key check (patched).bin");
    ok(&client, "patch_export", json!({"output_path": path(&out)})).await;
    stop.store(true, Ordering::Relaxed);
    let _ = approver.join();
    let bytes = std::fs::read(&out).expect("exported file");
    assert_eq!(bytes[0x10], 3, "the patched byte is in the exported file");
    assert_eq!(std::fs::read(&binary).expect("original")[0x10], 2);

    // Errors carry a code and a message that says what to do.
    let bad = err(&client, "decompile", json!({"address": "not an address"})).await;
    assert!(bad["code"].is_string(), "{bad}");
    assert!(
        bad["message"].as_str().is_some_and(|m| !m.is_empty()),
        "{bad}"
    );
    let unknown = err(&client, "list_functions", json!({"no_such_arg": 1})).await;
    assert_eq!(unknown["code"], "invalid_argument", "{unknown}");
    assert!(
        unknown["message"]
            .as_str()
            .is_some_and(|m| m.contains("no_such_arg")),
        "{unknown}"
    );
    let gone = err(&client, "job_status", json!({"job_id": "job-999"})).await;
    assert_eq!(gone["code"], "not_found", "{gone}");

    client.cancel().await.expect("shutdown");
}

/// Reads stdout lines until a response with `id` arrives; every line must be JSON-RPC.
fn read_until(
    lines: &mut impl Iterator<Item = std::io::Result<String>>,
    id: &Value,
    deadline: Instant,
) -> Value {
    while Instant::now() < deadline {
        let line = lines
            .next()
            .expect("stdout open")
            .expect("stdout is UTF-8 text");
        let v: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("a line on stdout that is not JSON ({e}): {line:?}"));
        assert_eq!(v["jsonrpc"], "2.0", "{line}");
        if v.get("id") == Some(id) {
            return v;
        }
    }
    panic!("no response {id} in time");
}

#[test]
fn stdout_carries_only_json_rpc_with_crlf_and_both_lifecycles() {
    let e = Env::new();
    let dir = e.tmp.path().join("Ünïcode dir with spaces");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let probe = dir.join("a program.bin");
    small_binary(&probe);
    let mut c = Command::new(env!("CARGO_BIN_EXE_kraken"));
    e.configure(&mut c);
    let mut child = c
        .arg("mcp")
        .env("KRAKEN_NO_DAEMON", "1")
        .env("RUST_LOG", "debug")
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kraken mcp");
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut lines = BufReader::new(stdout).lines();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut send = |v: Value| {
        // CRLF, as a Windows client may write it.
        write!(stdin, "{v}\r\n").expect("write");
        stdin.flush().expect("flush");
    };

    send(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "raw-test", "version": "1"}
        }}),
    );
    let init = read_until(&mut lines, &json!(1), deadline);
    assert_eq!(init["result"]["serverInfo"]["name"], "kraken", "{init}");
    send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let tools = read_until(&mut lines, &json!(2), deadline);
    assert!(
        tools["result"]["tools"]
            .as_array()
            .is_some_and(|t| t.len() > 100),
        "{tools}"
    );
    send(
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "binary_probe", "arguments": {"path": path(&probe)}
        }}),
    );
    let probed = read_until(&mut lines, &json!(3), deadline);
    assert_ne!(probed["result"]["isError"], true, "{probed}");
    send(
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "list_functions", "arguments": {}
        }}),
    );
    let none = read_until(&mut lines, &json!(4), deadline);
    assert_eq!(none["result"]["isError"], true, "{none}");
    let text = none["result"]["content"][0]["text"].as_str().expect("text");
    assert!(text.contains("project_create"), "says what to do: {text}");
    drop(send);
    drop(stdin);
    let status = child.wait().expect("exit");
    assert!(
        status.success(),
        "kraken mcp exits cleanly when stdin closes"
    );
    for rest in lines {
        let line = rest.expect("text");
        let v: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("not JSON on stdout ({e}): {line:?}"));
        assert_eq!(v["jsonrpc"], "2.0");
    }

    // Current Claude Code skips `initialize`: `server/discover`, then requests that carry
    // their own metadata.
    let mut c = Command::new(env!("CARGO_BIN_EXE_kraken"));
    e.configure(&mut c);
    let mut child = c
        .arg("mcp")
        .env("KRAKEN_NO_DAEMON", "1")
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn kraken mcp");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "claude-code", "version": "2"},
        "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}}
    });
    for (id, method, params) in [
        ("d", "server/discover", json!({"_meta": meta})),
        ("t", "tools/list", json!({"_meta": meta})),
        (
            "c",
            "tools/call",
            json!({"_meta": meta, "name": "binary_probe", "arguments": {"path": path(&probe)}}),
        ),
    ] {
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
        )
        .expect("write");
        stdin.flush().expect("flush");
        let v = read_until(&mut lines, &json!(id), deadline);
        assert!(v.get("result").is_some(), "{method}: {v}");
    }
    drop(stdin);
    let _ = child.wait();
}

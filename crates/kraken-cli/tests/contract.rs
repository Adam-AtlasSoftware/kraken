//! Contract test: every registry command gives identical output JSON through the CLI code path
//! (`--json`, in process) and through an rmcp client talking to an in-process kraken-mcp server.
//! Both surfaces act as the same agent; author, run ids, timestamps and temp paths are normalised.

mod common;

use std::sync::Arc;

use common::*;
use kraken_cli::CliAuthor;
use kraken_mcp::{KrakenMcp, McpOptions, serve_transport};
use kraken_registry::Registry;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use serde_json::{Value, json};

const CLI_RUN: &str = "run-cli-1";
const MCP_RUN: &str = "run-mcp-1";

struct Surfaces {
    cli: Rig,
    cli_dir: String,
    mcp_session: Arc<kraken_registry::Session>,
    mcp_dir: String,
    client: rmcp::service::RunningService<rmcp::RoleClient, ApprovingClient>,
    _work: Workdir,
    binary: String,
}

async fn surfaces() -> Surfaces {
    let work = workdir();
    let cli = rig(
        CliAuthor::Agent {
            id: "bot".into(),
            run_id: CLI_RUN.into(),
        },
        vec![],
    );
    let mcp_factory = Arc::new(FakeFactory {
        fixture: default_named(),
    });
    let mcp_session = Arc::new(kraken_registry::Session::new(mcp_factory));
    let server = KrakenMcp::new(
        Arc::new(Registry::standard()),
        mcp_session.clone(),
        McpOptions {
            agent_id: Some("bot".into()),
            run_id: Some(MCP_RUN.into()),
            ..McpOptions::default()
        },
    );
    let (c, s) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let _ = serve_transport(server, s).await;
    });
    let client = ApprovingClient.serve(c).await.expect("client connects");
    Surfaces {
        cli,
        cli_dir: kraken_proto::fspath::canonicalize(work.tmp.path())
            .expect("canonical")
            .join("proj-cli")
            .to_string_lossy()
            .into_owned(),
        mcp_session,
        mcp_dir: kraken_proto::fspath::canonicalize(work.tmp.path())
            .expect("canonical")
            .join("proj-mcp")
            .to_string_lossy()
            .into_owned(),
        binary: work.binary.to_string_lossy().into_owned(),
        _work: work,
        client,
    }
}

fn kebab(name: &str) -> String {
    name.replace('_', "-")
}

/// Calls `tool` over MCP; returns the output JSON, or the ProtoError JSON for `isError`.
async fn mcp_call(s: &Surfaces, tool: &str, args: &Value) -> (bool, Value) {
    let obj = args.as_object().cloned().unwrap_or_default();
    let r: CallToolResult = s
        .client
        .call_tool(CallToolRequestParams::new(tool.to_string()).with_arguments(obj))
        .await
        .unwrap_or_else(|e| panic!("{tool}: protocol error {e}"));
    let text = r
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    let from_text: Value = serde_json::from_str(&text).expect("content text is JSON");
    if r.is_error == Some(true) {
        assert!(
            r.structured_content.is_none(),
            "{tool}: errors carry text only"
        );
        (false, from_text)
    } else {
        let structured = r.structured_content.expect("structured content");
        assert_eq!(
            structured, from_text,
            "{tool}: text and structured content agree"
        );
        (true, structured)
    }
}

async fn cli_call(s: &Surfaces, tool: &str, args: &Value, extra: &[&str]) -> (bool, Value) {
    let text = args.to_string();
    // The rig runs the CLI as an agent author; a person approves its project_create with --yes.
    let mut argv = vec!["--json", "--yes", "--project", "/nonexistent-never-used"];
    let sub = kebab(tool);
    argv.push(&sub);
    argv.extend_from_slice(extra);
    argv.push("--args-json");
    argv.push(&text);
    let r = kraken(&s.cli.env, &argv).await;
    (r.code == 0, r.json())
}

fn normalise(v: &Value, s: &Surfaces) -> Value {
    // The text is JSON, so a Windows path appears with its backslashes escaped.
    let escaped = |p: &str| {
        let q = Value::String(p.to_string()).to_string();
        q[1..q.len() - 1].to_string()
    };
    let text = v
        .to_string()
        .replace(&escaped(&s.cli_dir), "<dir>")
        .replace(&escaped(&s.mcp_dir), "<dir>")
        .replace(CLI_RUN, "<run>")
        .replace(MCP_RUN, "<run>");
    let mut out: Value = serde_json::from_str(&text).expect("still JSON");
    zero_timestamps(&mut out);
    out
}

fn zero_timestamps(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                if k == "ts_ms" || k == "elapsed_ms" {
                    *x = json!(0);
                } else if k == "engine_dir"
                    && x.as_str().is_some_and(|d| d.starts_with("ghidra-rebuild-"))
                {
                    *x = json!("ghidra-rebuild-<ms>");
                } else {
                    zero_timestamps(x);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(zero_timestamps),
        _ => {}
    }
}

/// Runs one step on both surfaces and asserts the results are identical.
async fn both(s: &Surfaces, tool: &str, args: Value) -> Value {
    let (cli_ok, cli) = cli_call(s, tool, &args, &[]).await;
    let (mcp_ok, mcp) = mcp_call(s, tool, &args).await;
    assert_eq!(
        cli_ok, mcp_ok,
        "{tool}: success differs\ncli: {cli}\nmcp: {mcp}"
    );
    let (cli, mcp) = (normalise(&cli, s), normalise(&mcp, s));
    // MCP leaves the decompiler's per-span tokens out (kraken-mcp's `slim`); the rest is equal.
    let mut slim = cli.clone();
    if matches!(tool, "decompile" | "decompile_patched")
        && let Some(t) = slim.get_mut("tokens")
    {
        *t = Value::Array(Vec::new());
    }
    assert_eq!(slim, mcp, "{tool} {args}: outputs differ");
    cli
}

/// A job command: the CLI waits for the job and prints the final job view, MCP starts the job
/// and awaits it.
async fn both_job(s: &Surfaces, tool: &str) -> Value {
    let (cli_ok, cli) = cli_call(s, tool, &json!({}), &[]).await;
    let (started_ok, started) = mcp_call(s, tool, &json!({})).await;
    assert!(started_ok, "{tool}: {started}");
    let (mcp_ok, mcp) = mcp_call(
        s,
        "job_await",
        &json!({"job_id": started["job_id"], "timeout_ms": 20000}),
    )
    .await;
    assert!(cli_ok && mcp_ok, "{tool}: cli {cli} mcp {mcp}");
    let (cli, mcp) = (normalise(&cli, s), normalise(&mcp, s));
    assert_eq!(cli, mcp, "{tool}: waited job views differ");
    assert_eq!(cli["status"], "succeeded", "{tool}: {cli}");
    cli
}

#[test]
fn every_registry_command_is_identical_over_cli_and_mcp() {
    // One very large future (every step inline); a debug build outgrows the 2 MiB test and
    // worker threads, so both get room.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(16 * 1024 * 1024)
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(Box::pin(every_registry_command_identical()));
        })
        .expect("test thread")
        .join()
        .expect("the contract steps passed");
}

async fn every_registry_command_identical() {
    let s = surfaces().await;
    let mut covered = std::collections::BTreeSet::new();
    // The debugger and emulate_call need the Unix sandbox and are not registered elsewhere, so
    // neither surface offers them there and their steps are skipped.
    let available: std::collections::BTreeSet<String> = Registry::standard()
        .iter()
        .map(|e| e.spec().name.clone())
        .collect();
    macro_rules! step {
        ($tool:expr, $args:expr) => {{
            covered.insert($tool.to_string());
            if available.contains($tool) {
                // Boxed: every step inlined in this one future overflows the test thread's stack.
                Box::pin(both(&s, $tool, $args)).await
            } else {
                Value::Null
            }
        }};
    }

    // Project lifecycle: each surface creates its own project directory.
    covered.insert("project_create".to_string());
    let cli_create = cli_call(
        &s,
        "project_create",
        &json!({"binary": s.binary, "project_dir": s.cli_dir}),
        &[],
    )
    .await;
    let mcp_create = mcp_call(
        &s,
        "project_create",
        &json!({"binary": s.binary, "project_dir": s.mcp_dir}),
    )
    .await;
    assert!(
        cli_create.0 && mcp_create.0,
        "{cli_create:?} {mcp_create:?}"
    );
    assert_eq!(normalise(&cli_create.1, &s), normalise(&mcp_create.1, &s));
    assert!(s.mcp_session.project().is_ok());

    step!("project_info", json!({}));
    step!("next_steps", json!({"limit": 3}));
    step!("binary_probe", json!({"path": s.binary}));
    step!("firmware_identify", json!({"path": s.binary}));
    step!("debuginfo_probe", json!({"path": s.binary}));
    step!(
        "debuginfo_attach",
        json!({"debug_file": "/nonexistent/prog.debug"})
    );
    step!("debuginfo_detach", json!({}));

    covered.extend(["analyze".to_string(), "job_await".to_string()]);
    let analysis = both_job(&s, "analyze").await;
    assert_eq!(analysis["result"]["function_count"], 3);
    let job_id = analysis["job_id"].clone();
    step!("job_status", json!({"job_id": job_id}));
    step!("job_await", json!({"job_id": job_id, "timeout_ms": 500}));
    step!("job_cancel", json!({"job_id": job_id}));
    step!("job_status", json!({"job_id": "job-99"}));

    // Queries.
    let list = step!("list_functions", json!({}));
    assert_eq!(list["items"].as_array().map(Vec::len), Some(3));
    step!("list_functions", json!({"limit": 1, "name_filter": "fun_"}));
    step!("get_function", json!({"address": "0x401000"}));
    step!("decompile", json!({"address": "0x401040"}));
    step!("decompile", json!({"address": "0x999999"}));

    // Program data.
    let map = step!("memory_map", json!({}));
    assert!(map["blocks"].as_array().is_some_and(|b| !b.is_empty()));
    step!("read_bytes", json!({"address": "0x401000", "length": 16}));
    step!("read_bytes", json!({"address": "0x401000", "length": 0}));
    let listing = step!("disassemble", json!({"function": "0x401000"}));
    assert_eq!(listing["items"].as_array().map(Vec::len), Some(16));
    step!(
        "disassemble",
        json!({"address": "0x401000", "max_instructions": 3})
    );
    step!("disassemble", json!({}));
    let xr = step!("xrefs", json!({"address": "0x401040", "direction": "to"}));
    assert_eq!(xr["items"].as_array().map(Vec::len), Some(1));
    step!("callers", json!({"address": "0x401040"}));
    step!("callees", json!({"address": "0x401000"}));
    step!("cfg", json!({"function": "0x401000"}));
    step!("jump_tables", json!({}));
    step!("strings", json!({}));
    step!("imports", json!({}));
    step!("exports", json!({}));

    // Edits as an agent: additive edits apply, overwrites and structural edits become proposals.
    let renamed = step!(
        "rename_symbol",
        json!({"address": "0x401000", "new_name": "entry_main"})
    );
    assert_eq!(renamed["status"], "applied");
    let overwrite = step!(
        "rename_symbol",
        json!({"address": "0x401000", "new_name": "entry_again"})
    );
    assert_eq!(overwrite["status"], "proposed");
    assert!(
        overwrite["proposal"].is_object(),
        "proposal convention: {overwrite}"
    );
    let commented = step!(
        "set_comment",
        json!({"address": "0x401040", "kind": "plate", "text": "helper of main"})
    );
    assert_eq!(commented["status"], "applied", "{commented}");
    let typed = step!(
        "set_type",
        json!({"address": "0x401040", "prototype": {
            "return_type": {"kind": "primitive", "class": "void", "size": 0, "signed": false},
            "params": [], "calling_convention": "__cdecl", "varargs": false, "noreturn": false}})
    );
    assert_eq!(typed["status"], "applied", "{typed}");
    let cc = step!(
        "set_calling_convention",
        json!({"address": "0x401040", "convention": "__cdecl"})
    );
    assert_eq!(cc["status"], "applied", "{cc}");
    let local = step!(
        "set_local",
        json!({"address": "0x401040", "storage": "stack:0xfffffffffffffff0", "name": "total"})
    );
    assert_eq!(local["status"], "applied", "{local}");
    let created = step!(
        "create_function",
        json!({"address": "0x401100", "name": "fresh"})
    );
    assert_eq!(created["status"], "proposed");
    step!("delete_function", json!({"address": "0x401080"}));
    step!(
        "set_function_bounds",
        json!({"address": "0x401040", "start": "0x401040", "end": "0x401070"})
    );
    step!("rename_symbol", json!({"address": "0x401040"}));
    step!(
        "rename_symbol",
        json!({"address": "0x401040", "new_name": "x", "bogus": 1})
    );
    // An item without its name is refused on its own; nothing is logged.
    let bulk = step!(
        "apply_edits",
        json!({"edits": [{"op": "rename", "address": "0x401040"}]})
    );
    assert_eq!(bulk["rejected"], 1, "{bulk}");
    let sym = step!(
        "symbols_import",
        json!({"text": "0x401000,entry_main\n", "dry_run": true})
    );
    assert_eq!(sym["dry_run"], true, "{sym}");
    step!("symbols_export", json!({"format": "csv"}));
    step!("symbols_export", json!({"format": "sarif"}));
    step!("debuginfo_export", json!({}));
    step!("symbols_import", json!({"text": "x", "path": "y"}));
    let nav = step!(
        "gui_navigate",
        json!({"address": "0x401040", "tab": "listing"})
    );
    assert_eq!(nav["requested"], true, "{nav}");
    let ui = step!("ui_action", json!({"tab": "listing"}));
    assert_eq!(ui["requested"], true, "{ui}");
    let refused = step!("ui_action", json!({"action": "quit"}));
    assert_eq!(refused["code"], "unsupported", "{refused}");
    step!(
        "ui_highlight",
        json!({"target": "history", "note": "look here"})
    );
    let state = step!("ui_state", json!({}));
    assert_eq!(state["attached"], false, "{state}");
    let help = step!("kraken_help", json!({"query": "local models", "limit": 2}));
    assert!(
        help["sections"].as_array().is_some_and(|a| !a.is_empty()),
        "{help}"
    );
    step!("local_model_recommend", json!({}));

    // Search and bookmarks.
    step!("search", json!({"query": "main", "kind": "names"}));
    step!(
        "bookmark_add",
        json!({"address": "0x401040", "note": "look here"})
    );
    step!("bookmark_list", json!({}));
    step!("bookmark_remove", json!({"address": "0x401040"}));

    // Types, as C.
    step!("types_list", json!({"name_filter": "po"}));
    step!("type_get", json!({"name": "point", "dependencies": true}));
    let defined = step!(
        "type_define",
        json!({"c_declaration": "struct packet { unsigned short len; char tag; };"})
    );
    assert_eq!(defined["types"], json!(["packet"]), "{defined}");
    step!(
        "type_edit_field",
        json!({"type_name": "packet", "field": "len", "new_name": "length"})
    );
    let gone = step!("type_delete", json!({"name": "packet"}));
    assert_eq!(
        gone["status"], "proposed",
        "an agent's deletion waits for approval: {gone}"
    );
    let bad = step!(
        "type_define",
        json!({"c_declaration": "struct a { nosuch x; };"})
    );
    assert_eq!(bad["code"], "invalid_argument", "{bad}");

    // AI usage: nothing called a model here, so the ledger is empty on every surface.
    let usage = step!("ai_usage", json!({}));
    assert_eq!(usage["totals"]["calls"], 0, "{usage}");
    step!("ai_usage", json!({"scope": "run", "run_id": "job-1"}));
    let bad = step!("ai_usage", json!({"scope": "run"}));
    assert_eq!(bad["code"], "invalid_argument", "{bad}");
    let jobs = step!("ai_jobs", json!({}));
    assert_eq!(jobs["running"], 0, "{jobs}");

    // Proposals and history.
    step!("proposals_list", json!({"status": "all"}));
    let denied = step!("proposal_accept", json!({"id": 1}));
    assert_eq!(denied["code"], "rejected_human_priority", "{denied}");
    step!("proposal_reject", json!({"id": 1}));
    step!("history", json!({}));
    step!("history", json!({"limit": 2}));
    step!("undo", json!({}));
    let run_cli = json!({"run_id": CLI_RUN});
    let run_mcp = json!({"run_id": MCP_RUN});
    {
        covered.insert("undo_run".to_string());
        let (a_ok, a) = cli_call(&s, "undo_run", &run_cli, &[]).await;
        let (b_ok, b) = mcp_call(&s, "undo_run", &run_mcp).await;
        assert_eq!(a_ok, b_ok);
        assert_eq!(normalise(&a, &s), normalise(&b, &s));
    }
    step!("history", json!({}));
    step!("undo_preview", json!({"entry_id": 2}));
    step!("undo_preview", json!({"entry_id": 999}));
    step!("undo_entry", json!({"entry_id": 2}));
    step!("undo_entry", json!({"entry_id": 999, "cascade": true}));
    step!("tainted_list", json!({}));
    step!("tainted_clear", json!({"address": "0x401040"}));
    step!("history", json!({}));

    covered.insert("rebuild".to_string());
    let rebuilt = both_job(&s, "rebuild").await;
    assert!(rebuilt["result"]["replayed"].is_number(), "{rebuilt}");
    step!("list_functions", json!({}));

    // Byte patches: the overlay alike over both surfaces. Exporting is dangerous and is refused
    // alike without an approver; running is refused alike (no emulator for the fixture).
    step!(
        "patch_set",
        json!({"address": "0x401040", "bytes": "90", "note": "nop"})
    );
    step!("patch_list", json!({}));
    step!(
        "assemble",
        json!({"address": "0x401040", "text": "xor eax, eax"})
    );
    step!(
        "assemble",
        json!({"address": "0x401040", "text": "frobnicate"})
    );
    step!("patch_export", json!({"output_path": "patched.bin"}));
    step!("patch_export_diff", json!({"output_path": "patched.ips"}));
    step!(
        "patch_import",
        json!({"path": "missing.ips", "preview": true})
    );
    step!("emulate_run", json!({"patched": true}));
    step!(
        "disassemble",
        json!({"function": "0x401000", "patched": true})
    );
    step!("decompile_patched", json!({"address": "0x401040"}));
    step!("emulate_call", json!({"address": "0x401040"}));
    step!("emulate_compare", json!({}));
    step!("patch_lint", json!({}));
    step!("patch_verify", json!({}));
    // Patch intents in preview record nothing; a branch edit on a non-branch is refused alike.
    step!("patch_nop", json!({"address": "0x401040", "preview": true}));
    step!(
        "patch_branch",
        json!({"address": "0x401040", "mode": "invert", "preview": true})
    );
    step!(
        "patch_return",
        json!({"address": "0x401040", "value": 1, "preview": true})
    );
    step!(
        "patch_fill",
        json!({"address": "0x401040", "length": 2, "pattern": "cc", "preview": true})
    );
    step!(
        "patch_constant",
        json!({"address": "0x401040", "value": 7, "preview": true})
    );
    step!(
        "patch_asm",
        json!({"address": "0x401040", "text": "xor eax, eax; ret", "preview": true})
    );
    // The fixture is not a PE file, so a code cave is refused the same way everywhere.
    step!(
        "patch_cave",
        json!({"address": "0x401040", "text": "xor eax, eax; ret", "preview": true})
    );
    step!(
        "patch_string",
        json!({"address": "0x401040", "text": "hi", "preview": true})
    );
    step!(
        "patch_group_set",
        json!({"name": "logging", "description": "turn on debug logging"})
    );
    step!("patch_group_list", json!({}));
    step!(
        "patch_group_assign",
        json!({"group": "logging", "addresses": ["0x401040"]})
    );
    step!(
        "patch_group_enable",
        json!({"name": "logging", "enabled": false})
    );
    step!("patch_group_remove", json!({"name": "logging"}));
    // The debugger: no session is open, so every session command answers alike.
    step!("debug_sessions", json!({}));
    for (name, args) in [
        ("debug_step", json!({"session": 99})),
        ("debug_step_over", json!({"session": 99})),
        ("debug_step_out", json!({"session": 99})),
        ("debug_continue", json!({"session": 99})),
        ("debug_run_to", json!({"session": 99, "symbol": "main"})),
        ("debug_break_set", json!({"session": 99, "symbol": "main"})),
        (
            "debug_break_remove",
            json!({"session": 99, "symbol": "main"}),
        ),
        ("debug_break_list", json!({"session": 99})),
        ("debug_regs", json!({"session": 99})),
        (
            "debug_mem_read",
            json!({"session": 99, "address": "0x401040"}),
        ),
        ("debug_disasm", json!({"session": 99})),
        ("debug_state", json!({"session": 99})),
        ("debug_gdb_serve", json!({"session": 99})),
        (
            "debug_watch_set",
            json!({"session": 99, "address": "0x401040"}),
        ),
        (
            "debug_watch_remove",
            json!({"session": 99, "address": "0x401040"}),
        ),
        ("debug_reverse_step", json!({"session": 99})),
        ("debug_reverse_continue", json!({"session": 99})),
        ("debug_stop", json!({"session": 99})),
    ] {
        step!(name, args);
    }
    step!("debug_start", json!({}));
    step!("debug_stop", json!({"session": 1}));
    step!("patch_remove", json!({"address": "0x401040"}));
    step!("patch_remove", json!({"address": "0x401040"}));
    // A patch by file offset reaches bytes no block maps: alike over both surfaces.
    step!(
        "patch_set",
        json!({"offset": "0x1", "bytes": "41", "note": "header byte"})
    );
    step!("patch_list", json!({}));
    step!("patch_set", json!({"bytes": "41"}));
    step!("patch_set", json!({"offset": "0xffff", "bytes": "41"}));
    step!("patch_remove", json!({"offset": "0x1"}));
    step!("patch_remove", json!({"offset": "0x1"}));

    let closed = step!("project_close", json!({}));
    assert_eq!(closed["closed"], true, "{closed}");

    // Reopening the project through both surfaces.
    {
        covered.insert("project_open".to_string());
        let (a_ok, a) = cli_call(&s, "project_open", &json!({"project_dir": s.cli_dir}), &[]).await;
        let (b_ok, b) = mcp_call(&s, "project_open", &json!({"project_dir": s.mcp_dir})).await;
        assert!(a_ok && b_ok, "{a} {b}");
        assert_eq!(normalise(&a, &s), normalise(&b, &s));
    }
    // A directory that does not exist, under the (normalised) work dir so the path is valid
    // and absolute on every platform.
    let missing = std::path::Path::new(&s.cli_dir)
        .join("no-such-project")
        .to_string_lossy()
        .into_owned();
    step!("project_open", json!({"project_dir": missing}));

    // The rewrite pipeline is not attached to these sessions; every surface says so alike. Its
    // behaviour is tested in kraken-rewrite (commands) and tests/rewrite.rs (CLI).
    for (name, args) in [
        ("rewrite_plan", json!({})),
        ("rewrite_status", json!({})),
        ("rewrite_unit", json!({"address": "0x401040"})),
        ("rewrite_function", json!({"address": "0x401040"})),
        ("rewrite_spec", json!({"scope": "all"})),
        ("rewrite_export", json!({"dir": "out"})),
        ("rewrite_build", json!({"dir": "out"})),
        ("rewrite_preload_build", json!({"dir": "out"})),
        ("rewrite_hint_get", json!({"address": "0x401040"})),
        (
            "rewrite_hint_set",
            json!({"address": "0x401040", "hints": {"notes": "x"}}),
        ),
        ("rewrite_program", json!({"scope": "all"})),
        ("rewrite_program_status", json!({})),
        ("rewrite_check", json!({})),
        ("rewrite_cache", json!({"action": "stats"})),
        ("rewrite_verify", json!({"unit": "ru-1"})),
        ("rewrite_harvest", json!({"address": "0x401040"})),
        ("rewrite_add_case", json!({"unit": "ru-1", "args": [1]})),
        (
            "rewrite_spec_edit",
            json!({"address": "0x401040", "markdown": "x"}),
        ),
        (
            "patch_from_source",
            json!({"address": "0x401040", "source": "int f(void) { return 7; }"}),
        ),
        ("integrations_list", json!({})),
        (
            "integration_install",
            json!({"id": "mgba", "accept_licence": true}),
        ),
        (
            "integration_use_path",
            json!({"id": "mgba", "path": "/bin/true"}),
        ),
        ("integration_remove", json!({"id": "mgba"})),
        ("emulator_run", json!({"id": "mgba"})),
        ("wine_run", json!({})),
        (
            "integration_install_start",
            json!({"id": "mgba", "accept_licence": true}),
        ),
        ("setup_status", json!({})),
        ("setup_ghidra", json!({})),
        ("setup_native", json!({})),
        ("setup_dotnet", json!({})),
        ("setup_rust", json!({})),
        ("setup_sysroots", json!({})),
        ("update_status", json!({})),
        ("update_check", json!({})),
        ("update_apply", json!({})),
        ("update_rollback", json!({})),
        ("local_model_setup", json!({})),
        ("local_model_list", json!({})),
        ("local_model_devices", json!({})),
        ("local_model_status", json!({"model": "m"})),
        ("local_model_start", json!({"model": "m"})),
        ("local_model_hold", json!({"model": "m"})),
        ("local_model_release", json!({"model": "m"})),
        ("local_model_stop", json!({"model": "m"})),
    ] {
        let r = step!(name, args);
        assert_eq!(r["code"], "unsupported", "{name}: {r}");
    }
    // The assistant jobs validate their arguments before anything else, so these never reach a
    // model; the behaviour is tested in kraken-assist (tests/jobs.rs). config_get and
    // config_set work on the real config file, so tests/config_commands.rs in kraken-host covers them.
    for (name, args) in [
        ("assist_explain", json!({"address": ""})),
        ("assist_overview", json!({"bogus": 1})),
        ("assist_auto_name", json!({"limit": 0})),
    ] {
        let r = step!(name, args);
        assert_eq!(r["code"], "invalid_argument", "{name}: {r}");
    }
    covered.extend(["config_get".to_string(), "config_set".to_string()]);
    // debuginfo_find and debuginfo_servers read the consent in config.toml and download: they are
    // tested in kraken-registry (tests/debuginfo_find.rs) against a local server.
    covered.extend([
        "debuginfo_find".to_string(),
        "debuginfo_servers".to_string(),
    ]);
    // debug_trace runs the emulator in a confined child: tested in kraken-e2e (trace_native.rs).
    covered.insert("debug_trace".to_string());
    step!("coverage_list", json!({}));
    step!("coverage_blocks", json!({"limit": 5}));
    step!("coverage_clear", json!({}));
    let denied = step!("rewrite_accept", json!({"unit": "ru-1"}));
    assert_eq!(denied["code"], "rejected_human_priority", "{denied}");
    for cmd in ["rewrite_reject", "rewrite_unaccept"] {
        let denied = step!(cmd, json!({"unit": "ru-1"}));
        assert_eq!(denied["code"], "rejected_human_priority", "{cmd}: {denied}");
    }

    let all: Vec<String> = Registry::standard()
        .iter()
        .map(|e| e.spec().name.clone())
        .collect();
    let missing: Vec<&String> = all.iter().filter(|n| !covered.contains(*n)).collect();
    assert!(
        missing.is_empty(),
        "commands without a contract step: {missing:?}"
    );

    s.client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_wait_prints_the_started_job_like_mcp() {
    let s = surfaces().await;
    let create = json!({"binary": s.binary, "project_dir": s.cli_dir});
    let (ok, _) = cli_call(&s, "project_create", &create, &[]).await;
    assert!(ok);
    let create = json!({"binary": s.binary, "project_dir": s.mcp_dir});
    let (ok, _) = mcp_call(&s, "project_create", &create).await;
    assert!(ok);
    let (cli_ok, cli) = cli_call(&s, "analyze", &json!({}), &["--no-wait"]).await;
    let (mcp_ok, mcp) = mcp_call(&s, "analyze", &json!({})).await;
    assert!(cli_ok && mcp_ok);
    assert_eq!(cli, mcp);
    assert_eq!(cli, json!({"job_id": "job-1", "already_running": false}));
    s.client.cancel().await.expect("client closes");
}

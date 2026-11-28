//! Patching MSVC-built Windows programs end to end on the native engine (`corpus/msvc`).
//!
//! For x86-64 and 32-bit x86, an agent (an MCP client on an in-process `kraken-mcp` server, as
//! `kraken mcp` serves Claude Code) analyses the program, finds the check function by its PDB
//! name, disassembles and decompiles it and stages one patch of every kind (`patch_return`,
//! `patch_constant`, `patch_cave`, `patch_asm`, `patch_branch`, `patch_nop`, `patch_string`, and
//! `patch_set` by file offset), runs `patch_lint` and tries `patch_export`, which is refused
//! because the client cannot ask the person; the refusal names the CLI command. The person then
//! exports (as `kraken patch-export` does) and the test checks the copy: it parses, its checksum
//! is right, and run under wine (natively on Windows) it prints exactly the changed lines. A
//! patch file written by `patch_export_diff` and imported into a fresh project exports the same
//! bytes.
//!
//! The DLL test patches `gatelib`, which is linked at the programs' preferred base so Windows
//! always relocates it, from a copy carrying a (fake) Authenticode signature: a patch over a
//! relocated slot (the export turns its entry off), an address written over one (kept), new
//! code with an absolute address (an entry is added, on x86-64 inside a code cave), a stdcall
//! function made to return early (`ret 8`). `gateuse` loads the patched DLL and shows each one
//! took effect.
//!
//! Needs the native build and Sleigh specs (skips otherwise, like the other native tests). The
//! runs need wine on Linux (skipped with a message when absent); `KRAKEN_WINEPREFIX` picks the
//! prefix (default `~/.cache/kraken-dev/wine-pe`, made on first use).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use engine_native::{Isolation, NativeConfig, NativeEngine, WorkerOptions};
use kraken_engine::SharedEngine;
use kraken_mcp::{KrakenMcp, McpOptions, serve_transport};
use kraken_proto::ProtoError;
use kraken_registry::pefix::PeInfo;
use kraken_registry::{CallContext, EngineFactory, Registry, Session, Surface};
use rmcp::model::{CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation};
use rmcp::service::RunningService;
use rmcp::{ClientHandler, RoleClient, ServiceExt};
use serde_json::{Value, json};

const AGENT: &str = "pe-agent";

struct NativeFactory {
    config: NativeConfig,
}

#[async_trait]
impl EngineFactory for NativeFactory {
    async fn create(&self, engine_dir: &Path) -> Result<SharedEngine, ProtoError> {
        let mut config = self.config.clone();
        config.state_dir = Some(engine_dir.to_path_buf());
        Ok(Arc::new(NativeEngine::new(config)))
    }
}

fn native_config() -> Option<NativeConfig> {
    let Some(mut c) = NativeConfig::discover() else {
        eprintln!("skipped: no Sleigh specs (cargo xtask native-sla or KRAKEN_GHIDRA_HOME)");
        return None;
    };
    if !NativeEngine::is_usable(&c) {
        eprintln!("skipped: engine-native-sys was built without the decompiler sources");
        return None;
    }
    c.isolation = match WorkerOptions::default().locate() {
        Ok(worker) => Isolation::Worker(WorkerOptions::with_program(worker)),
        Err(e) => {
            eprintln!("note: running the engine in-process: {}", e.message);
            Isolation::InProcess
        }
    };
    Some(c)
}

fn corpus(rel: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/msvc")
        .join(rel);
    std::fs::canonicalize(&p).unwrap_or(p)
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).expect("hex address")
}

fn hexs(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone)]
struct Agent;

impl ClientHandler for Agent {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new(AGENT, "1.0"),
        )
    }
}

/// One agent session over MCP, as `kraken mcp --project` serves it.
struct AgentSession {
    client: RunningService<RoleClient, Agent>,
}

impl AgentSession {
    async fn start(registry: &Arc<Registry>, factory: &Arc<NativeFactory>, project: &Path) -> Self {
        let session = Arc::new(
            Session::open(project, factory.clone())
                .await
                .expect("open the project"),
        );
        let server = KrakenMcp::new(
            registry.clone(),
            session,
            McpOptions {
                bound_project: true,
                ..McpOptions::default()
            },
        );
        let (c, s) = tokio::io::duplex(1 << 22);
        tokio::spawn(async move {
            let _ = serve_transport(server, s).await;
        });
        let client = Agent.serve(c).await.expect("initialise");
        AgentSession { client }
    }

    async fn try_call(&self, tool: &str, args: Value) -> Result<Value, String> {
        let obj = args.as_object().cloned().unwrap_or_default();
        let r = self
            .client
            .call_tool(CallToolRequestParams::new(tool.to_string()).with_arguments(obj))
            .await
            .unwrap_or_else(|e| panic!("{tool}: protocol error: {e}"));
        if r.is_error == Some(true) {
            return Err(r
                .content
                .first()
                .and_then(|c| c.as_text())
                .map(|t| t.text.clone())
                .unwrap_or_default());
        }
        Ok(r.structured_content.expect("structured content"))
    }

    async fn call(&self, tool: &str, args: Value) -> Value {
        match self.try_call(tool, args.clone()).await {
            Ok(v) => v,
            Err(text) => panic!("{tool} {args} failed: {text}"),
        }
    }

    async fn analyze(&self) {
        let started = self.call("analyze", json!({})).await;
        let done = self
            .call(
                "job_await",
                json!({"job_id": started["job_id"], "timeout_ms": 480_000}),
            )
            .await;
        assert_eq!(done["status"], "succeeded", "analyze: {done}");
    }

    /// Every function as (address, name), following the cursor.
    async fn functions(&self) -> Vec<(u64, String)> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut args = json!({"limit": 200});
            if let Some(c) = &cursor {
                args["cursor"] = json!(c);
            }
            let page = self.call("list_functions", args).await;
            for f in page["items"].as_array().expect("items") {
                out.push((
                    hex(f["address"].as_str().expect("address")),
                    f["name"]["value"].as_str().unwrap_or_default().to_string(),
                ));
            }
            match page["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => return out,
            }
        }
    }

    /// The instructions of the function at `address`.
    async fn listing(&self, address: u64) -> Vec<Value> {
        self.call(
            "disassemble",
            json!({"function": format!("{address:#x}"), "max_instructions": 200}),
        )
        .await["items"]
            .as_array()
            .expect("items")
            .clone()
    }

    /// The address of the string containing `text` (exactly one).
    async fn string_at(&self, text: &str) -> u64 {
        let page = self
            .call("strings", json!({"filter": text, "limit": 20}))
            .await;
        let items = page["items"].as_array().expect("items");
        let hit = items
            .iter()
            .find(|s| {
                s["text"]["value"].as_str() == Some(text)
                    || s["value"]["value"].as_str() == Some(text)
            })
            .or_else(|| items.first())
            .unwrap_or_else(|| panic!("no string {text:?}: {page}"));
        hex(hit["address"].as_str().expect("address"))
    }

    async fn close(self) {
        self.client.cancel().await.expect("shut the session down");
    }
}

/// A function's address by the name the PDB gives it (x86 decorations allowed).
fn find(funcs: &[(u64, String)], name: &str) -> u64 {
    funcs
        .iter()
        .find(|(_, n)| {
            let bare = n.trim_start_matches('_');
            bare == name || bare.split('@').next() == Some(name)
        })
        .unwrap_or_else(|| panic!("no function {name} among {} functions", funcs.len()))
        .0
}

/// The person runs one command, as `kraken <command> --yes` does (dangerous ones approved).
async fn user(registry: &Registry, session: &Session, command: &str, args: Value) -> Value {
    let mut ctx = CallContext::user("adam", Surface::Cli);
    ctx.approval = Arc::new(kraken_registry::AutoApprove);
    registry
        .call_json(command, session, &ctx, args)
        .await
        .unwrap_or_else(|e| panic!("{command}: {e}"))
}

struct Rig {
    registry: Arc<Registry>,
    factory: Arc<NativeFactory>,
    tmp: tempfile::TempDir,
}

impl Rig {
    fn new(tag: &str) -> Option<Rig> {
        let config = native_config()?;
        Some(Rig {
            registry: Arc::new(Registry::standard()),
            factory: Arc::new(NativeFactory { config }),
            tmp: tempfile::Builder::new()
                .prefix(&format!("kraken-pe-{tag}-"))
                .tempdir()
                .expect("tempdir"),
        })
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.tmp.path().join(rel)
    }

    async fn create(&self, name: &str, binary: &Path) -> PathBuf {
        let project = self.path(name);
        let session = Session::new(self.factory.clone());
        let t = Instant::now();
        session
            .create_project(&project, binary)
            .await
            .expect("project_create");
        eprintln!(
            "project {name} created from {} in {:?}",
            binary.display(),
            t.elapsed()
        );
        project
    }

    async fn open(&self, project: &Path) -> Session {
        Session::open(project, self.factory.clone())
            .await
            .expect("open the project")
    }
}

// ---- running a Windows program ------------------------------------------------------------

/// Runs `exe` in `dir` and returns its standard output, or `None` (with a message) when it
/// cannot be run here.
fn run_windows(dir: &Path, exe: &str) -> Option<String> {
    #[cfg(windows)]
    {
        let out = std::process::Command::new(dir.join(exe))
            .current_dir(dir)
            .output()
            .expect("run the program");
        assert!(out.status.success(), "{exe} failed: {out:?}");
        Some(String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"))
    }
    #[cfg(not(windows))]
    {
        run_wine(dir, exe)
    }
}

#[cfg(not(windows))]
fn run_wine(dir: &Path, exe: &str) -> Option<String> {
    use std::process::{Command, Stdio};
    let wine = std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|p| p.join("wine"))
            .find(|p| p.is_file())
    });
    let Some(wine) = wine else {
        eprintln!("skipped running {exe}: wine is not installed");
        return None;
    };
    let prefix = std::env::var_os("KRAKEN_WINEPREFIX")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache/kraken-dev/wine-pe"))
        })
        .expect("a wine prefix");
    std::fs::create_dir_all(&prefix).expect("wine prefix dir");
    let mut child = Command::new(wine)
        .arg(dir.join(exe))
        .current_dir(dir)
        .env("WINEPREFIX", &prefix)
        .env("WINEDEBUG", "-all")
        .env(
            "WINEDLLOVERRIDES",
            "mscoree,mshtml,winemenubuilder.exe,winedbg.exe=d",
        )
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start wine");
    let deadline = Instant::now() + Duration::from_secs(600);
    loop {
        if child.try_wait().expect("wait for wine").is_some() {
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("{exe} under wine did not finish in 10 minutes");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let out = child.wait_with_output().expect("wine output");
    assert!(out.status.success(), "{exe} under wine failed: {out:?}");
    Some(String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"))
}

// ---- checks on the exported file ----------------------------------------------------------

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

/// The file parses as a PE image of the same kind and its checksum field is right.
fn check_pe(original: &[u8], patched: &[u8]) {
    use object::read::Object;
    let a = object::File::parse(original).expect("original parses");
    let b = object::File::parse(patched).expect("the patched file parses");
    assert_eq!(a.architecture(), b.architecture());
    assert_eq!(a.entry(), b.entry());
    let nt = le32(patched, 0x3c) as usize;
    let stored = le32(patched, nt + 24 + 64);
    assert_eq!(
        Some(stored),
        kraken_registry::patchfile::pe_checksum(patched),
        "the exported checksum is right"
    );
}

fn file_offset_of(image: &[u8], needle: &[u8]) -> u64 {
    image
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap_or_else(|| panic!("{:?} not in the file", String::from_utf8_lossy(needle)))
        as u64
}

const GATE_ORIGINAL: &str = "license: denied\nmode: trial\nlimit: 3\nlevel: 4\nbonus: 7\n\
    expiry: expired (-1)\nnag: please register\nstartup: done\nbuild: A\nshapes: 26\ncaught: 6\n\
    seh: 1\ngs: 12\n";
const GATE_PATCHED: &str = "license: ok\nmode: full\nlimit: 250\nlevel: 36\nbonus: 42\n\
    expiry: active\nstartup: done\nbuild: B\nshapes: 26\ncaught: 6\nseh: 1\ngs: 12\n";

async fn gate(arch: &str) {
    let Some(rig) = Rig::new(&format!("gate-{arch}")) else {
        return;
    };
    let exe = format!("gate-{arch}.exe");
    let binary = corpus(&format!("bin/{exe}"));
    let original = std::fs::read(&binary).expect("corpus binary");
    if let Some(out) = run_windows(binary.parent().expect("bin"), &exe) {
        assert_eq!(out, GATE_ORIGINAL, "the unpatched program");
    }
    let project = rig.create("proj", &binary).await;

    // ---- The agent: analyse, look, patch, check.
    let agent = AgentSession::start(&rig.registry, &rig.factory, &project).await;
    agent.analyze().await;
    let funcs = agent.functions().await;
    let check = find(&funcs, "check_license");
    let listing = agent.listing(check).await;
    assert!(listing.len() > 5, "{listing:?}");
    let c = agent
        .call("decompile", json!({"address": format!("{check:#x}")}))
        .await;
    let text = c["text"]["value"]
        .as_str()
        .unwrap_or_default()
        .to_lowercase();
    assert!(
        text.contains("0x1234abcd") || text.contains("305441741"),
        "the check's constant is in the C: {text}"
    );

    let mut staged = Vec::new();
    let r = agent
        .call(
            "patch_return",
            json!({"address": format!("{check:#x}"), "value": 1, "note": "accept every key"}),
        )
        .await;
    assert_eq!(r["edit"]["status"], "applied", "{r}");
    staged.push(r);

    let limit = find(&funcs, "item_limit");
    staged.push(
        agent
            .call(
                "patch_constant",
                json!({"address": format!("{limit:#x}"), "value": 250}),
            )
            .await,
    );

    let level = find(&funcs, "level");
    let cave = agent
        .call(
            "patch_cave",
            json!({
                "address": format!("{level:#x}"),
                "text": "mov eax, 5\nimul eax, eax, 7\nadd eax, 1\nret",
                "note": "a longer computation"
            }),
        )
        .await;
    assert_eq!(cave["cave_edit"]["status"], "applied", "{cave}");
    assert_eq!(cave["jump_edit"]["status"], "applied", "{cave}");
    assert_eq!(cave["section"], ".text", "{cave}");
    staged.push(cave);

    let bonus = find(&funcs, "bonus");
    staged.push(
        agent
            .call(
                "patch_asm",
                json!({"address": format!("{bonus:#x}"), "text": "mov eax, 42\nret"}),
            )
            .await,
    );

    let expiry = find(&funcs, "report_expiry");
    let jcc = agent
        .listing(expiry)
        .await
        .into_iter()
        .find(|r| r["flow"] == "conditional_jump")
        .expect("a conditional jump in report_expiry");
    staged.push(
        agent
            .call(
                "patch_branch",
                json!({"address": jcc["address"], "mode": "invert"}),
            )
            .await,
    );

    let startup = find(&funcs, "startup");
    let call = agent
        .listing(startup)
        .await
        .into_iter()
        .find(|r| {
            r["mnemonic"]
                .as_str()
                .is_some_and(|m| m.starts_with("CALL") || m.starts_with("call"))
        })
        .expect("the call to show_nag");
    staged.push(
        agent
            .call("patch_nop", json!({"address": call["address"]}))
            .await,
    );

    let mode = agent.string_at("mode: trial").await;
    staged.push(
        agent
            .call(
                "patch_string",
                json!({"address": format!("{mode:#x}"), "text": "mode: full"}),
            )
            .await,
    );

    let build = file_offset_of(&original, b"build: A\0") + 7;
    staged.push(
        agent
            .call(
                "patch_set",
                json!({"offset": format!("{build:#x}"), "bytes": hexs(b"B"), "note": "build letter"}),
            )
            .await,
    );
    for s in &staged {
        eprintln!("staged: {s}");
    }

    let lint = agent.call("patch_lint", json!({})).await;
    eprintln!("lint: {lint}");
    let findings = lint["findings"].as_array().expect("findings");
    assert!(
        findings.iter().any(|f| f["kind"] == "section_grown"),
        "the cave grows .text: {lint}"
    );
    assert!(
        !findings.iter().any(|f| f["kind"] == "export_refused"),
        "{lint}"
    );

    // The agent cannot export on its own: this client cannot ask the person.
    let refused = agent
        .try_call(
            "patch_export",
            json!({"output_path": "agent.exe", "overwrite": true}),
        )
        .await
        .expect_err("an agent without elicitation cannot export");
    assert!(
        refused.contains("kraken patch-export") && refused.contains("--output-path agent.exe"),
        "the refusal tells the agent what the person can run: {refused}"
    );
    agent.close().await;

    // ---- The person exports, as `kraken patch-export` does.
    let session = rig.open(&project).await;
    let list = user(&rig.registry, &session, "patch_list", json!({})).await;
    assert_eq!(list["total"], 9, "{list}");
    let outdir = rig.path("out");
    std::fs::create_dir_all(&outdir).expect("out dir");
    let out_path = outdir.join(&exe);
    let exported = user(
        &rig.registry,
        &session,
        "patch_export",
        json!({"output_path": out_path.display().to_string()}),
    )
    .await;
    eprintln!("export: {exported}");
    let fixes = exported["fixes"].as_array().cloned().unwrap_or_default();
    assert!(
        fixes.iter().any(|f| f["kind"] == "section_grown"),
        "{exported}"
    );
    let patched = std::fs::read(&out_path).expect("exported file");
    assert_eq!(patched.len(), original.len());
    check_pe(&original, &patched);
    // The cave is loaded: .text's VirtualSize covers it.
    let info = PeInfo::parse(&patched).expect("pe");
    let text_sec = info
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text");
    let cave_off = hex(staged[2]["cave_offset"].as_str().expect("cave offset"));
    assert!(u64::from(text_sec.raw_off + text_sec.vsize) > cave_off);
    // The PDB goes along so the copy can be debugged; the program does not need it.
    if let Some(out) = run_windows(&outdir, &exe) {
        assert_eq!(out, GATE_PATCHED, "every patch shows in the output");
    }

    // ---- The same patches as a patch file, imported into a fresh project.
    let bps = rig.path("gate.bps");
    let diff = user(
        &rig.registry,
        &session,
        "patch_export_diff",
        json!({"output_path": bps.display().to_string()}),
    )
    .await;
    eprintln!("diff: {diff}");
    drop(session);
    let fresh = rig.create("fresh", &binary).await;
    let session = rig.open(&fresh).await;
    let imported = user(
        &rig.registry,
        &session,
        "patch_import",
        json!({"path": bps.display().to_string()}),
    )
    .await;
    assert!(imported["applied"].as_u64().unwrap_or(0) > 0, "{imported}");
    let again = rig.path("again.exe");
    user(
        &rig.registry,
        &session,
        "patch_export",
        json!({"output_path": again.display().to_string()}),
    )
    .await;
    assert_eq!(
        std::fs::read(&again).expect("re-export"),
        patched,
        "a patch file round trip gives the same program"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn msvc_x64_program_patched_end_to_end() {
    gate("x64").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn msvc_x86_program_patched_end_to_end() {
    gate("x86").await;
}

// ---- the DLL: relocations, stdcall, signature ---------------------------------------------

const USE_ORIGINAL: &str = "flag: 1\ntier: basic\ncount: 3\ncheck: denied\nsum: 5\ntick: 2\n";
const USE_PATCHED: &str = "flag: 5\ntier: pro\ncount: 7\ncheck: ok\nsum: 40\ntick: 2\n";

/// `dll` with a fake Authenticode certificate table appended, and its checksum set.
fn signed(dll: &[u8]) -> Vec<u8> {
    let mut b = dll.to_vec();
    while !b.len().is_multiple_of(8) {
        b.push(0);
    }
    let at = b.len() as u32;
    // WIN_CERTIFICATE: length, revision 0x200, type PKCS_SIGNED_DATA, then (fake) data.
    b.extend_from_slice(&0x100u32.to_le_bytes());
    b.extend_from_slice(&0x0200u16.to_le_bytes());
    b.extend_from_slice(&0x0002u16.to_le_bytes());
    b.extend_from_slice(&[0x30; 0xf8]);
    let info = PeInfo::parse(&b).expect("pe");
    let dir = info.dirs_off + 4 * 8;
    b[dir..dir + 4].copy_from_slice(&at.to_le_bytes());
    b[dir + 4..dir + 8].copy_from_slice(&0x100u32.to_le_bytes());
    let nt = le32(&b, 0x3c) as usize;
    let sum = kraken_registry::patchfile::pe_checksum(&b).expect("checksum");
    b[nt + 88..nt + 92].copy_from_slice(&sum.to_le_bytes());
    b
}

async fn gatelib(arch: &str) {
    let Some(rig) = Rig::new(&format!("lib-{arch}")) else {
        return;
    };
    let dll = format!("gatelib-{arch}.dll");
    let user_exe = format!("gateuse-{arch}.exe");
    let bin = corpus("bin");
    if let Some(out) = run_windows(&bin, &user_exe) {
        assert_eq!(out, USE_ORIGINAL, "the unpatched DLL");
    }
    // The project is a signed copy (with its PDB beside it).
    let unsigned = std::fs::read(bin.join(&dll)).expect("corpus dll");
    let work = rig.path("in");
    std::fs::create_dir_all(&work).expect("in dir");
    let signed_path = work.join(&dll);
    std::fs::write(&signed_path, signed(&unsigned)).expect("signed copy");
    let pdb = format!("gatelib-{arch}.pdb");
    std::fs::copy(bin.join(&pdb), work.join(&pdb)).expect("pdb");
    let project = rig.create("proj", &signed_path).await;

    let agent = AgentSession::start(&rig.registry, &rig.factory, &project).await;
    agent.analyze().await;
    let funcs = agent.functions().await;
    let pe = PeInfo::parse(&unsigned).expect("pe");
    let word = if pe.is64 { 8 } else { 4 };

    // gl_flag reads a global: on x86 through a relocated absolute address. A constant over it
    // must not keep the relocation, or the loader adds the load offset to the 5.
    let flag = find(&funcs, "gl_flag");
    agent
        .call(
            "patch_asm",
            json!({"address": format!("{flag:#x}"), "text": "mov eax, 5"}),
        )
        .await;

    // The table of string pointers: point the first entry at the second string. The slot keeps
    // its relocation, since it still holds an address of the image.
    let basic = agent.string_at("tier: basic").await;
    let pro = agent.string_at("tier: pro").await;
    let needle: Vec<u8> = basic.to_le_bytes()[..word].to_vec();
    let hits = agent
        .call(
            "search",
            json!({"kind": "bytes", "query": hexs(&needle), "limit": 10}),
        )
        .await;
    let slot = hex(hits["items"][0]["address"]
        .as_str()
        .unwrap_or_else(|| panic!("the pointer to {basic:#x}: {hits}")));
    agent
        .call(
            "patch_set",
            json!({"address": format!("{slot:#x}"), "bytes": hexs(&pro.to_le_bytes()[..word])}),
        )
        .await;

    // gl_count: read g_seven through an absolute address, which needs a new relocation.
    let seven = {
        let sum = find(&funcs, "gl_sum");
        let rows = agent.listing(sum).await;
        // x86: mov ecx, dword ptr [g_seven]; x86-64: mov eax, dword ptr [rip + g_seven]. The
        // xrefs from gl_sum give the data address either way.
        let xrefs = agent
            .call(
                "xrefs",
                json!({"address": format!("{sum:#x}"), "direction": "from", "whole_function": true, "limit": 50}),
            )
            .await;
        eprintln!("gl_sum: {rows:?}\nxrefs: {xrefs}");
        xrefs["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter(|x| {
                x["kind"]
                    .as_str()
                    .is_some_and(|k| k.contains("read") || k.contains("data"))
            })
            .map(|x| hex(x["to"].as_str().unwrap_or("0x0")))
            .find(|a| *a != 0)
            .unwrap_or_else(|| panic!("the address of g_seven: {xrefs}"))
    };
    let count = find(&funcs, "gl_count");
    if pe.is64 {
        let cave = agent
            .call(
                "patch_cave",
                json!({
                    "address": format!("{count:#x}"),
                    "text": format!("mov rax, {seven:#x}\nmov eax, dword ptr [rax]\nret")
                }),
            )
            .await;
        eprintln!("cave: {cave}");
    } else {
        agent
            .call(
                "patch_asm",
                json!({
                    "address": format!("{count:#x}"),
                    "text": format!("mov eax, dword ptr [{seven:#x}]\nret")
                }),
            )
            .await;
    }

    // stdcall on x86: the early return must pop the arguments (`ret 8`).
    let sum = find(&funcs, "gl_sum");
    let ret = agent
        .call(
            "patch_return",
            json!({"address": format!("{sum:#x}"), "value": 40}),
        )
        .await;
    if !pe.is64 {
        assert!(
            ret["replacement"]
                .as_str()
                .is_some_and(|r| r.contains("c20800")),
            "a stdcall return pops 8 bytes: {ret}"
        );
    }
    let check = find(&funcs, "gl_check");
    agent
        .call(
            "patch_return",
            json!({"address": format!("{check:#x}"), "value": 1}),
        )
        .await;

    let lint = agent.call("patch_lint", json!({})).await;
    eprintln!("lint: {lint}");
    let kinds: Vec<&str> = lint["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|f| f["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"signature"), "{lint}");
    assert!(kinds.contains(&"relocation"), "{lint}");
    assert!(kinds.contains(&"relocation_added"), "{lint}");
    assert!(!kinds.contains(&"export_refused"), "{lint}");
    agent.close().await;

    let session = rig.open(&project).await;
    let outdir = rig.path("out");
    std::fs::create_dir_all(&outdir).expect("out dir");
    let out_path = outdir.join(&dll);
    let exported = user(
        &rig.registry,
        &session,
        "patch_export",
        json!({"output_path": out_path.display().to_string()}),
    )
    .await;
    eprintln!("export: {exported}");
    let fix_kinds: Vec<&str> = exported["fixes"]
        .as_array()
        .expect("fixes")
        .iter()
        .filter_map(|f| f["kind"].as_str())
        .collect();
    assert!(fix_kinds.contains(&"signature_removed"), "{exported}");
    assert!(fix_kinds.contains(&"relocation_kept"), "{exported}");
    assert!(fix_kinds.contains(&"relocation_added"), "{exported}");
    if !pe.is64 {
        assert!(fix_kinds.contains(&"relocation_disabled"), "{exported}");
    }
    let patched = std::fs::read(&out_path).expect("exported dll");
    assert_eq!(
        patched.len(),
        unsigned.len(),
        "the certificate table is cut off the end"
    );
    let out_info = PeInfo::parse(&patched).expect("pe");
    assert_eq!(out_info.dir(&patched, 4), None, "no certificate directory");
    check_pe(&unsigned, &patched);
    std::fs::copy(bin.join(&user_exe), outdir.join(&user_exe)).expect("copy the program");
    if let Some(out) = run_windows(&outdir, &user_exe) {
        assert_eq!(
            out, USE_PATCHED,
            "the relocated DLL runs every patch as meant"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn msvc_x64_dll_relocations_and_signature() {
    gatelib("x64").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn msvc_x86_dll_relocations_stdcall_and_signature() {
    gatelib("x86").await;
}

// ---- a large image ------------------------------------------------------------------------

/// Opening and patching a several-megabyte DLL stays quick: project creation, a patch, the
/// lint and the export. Uses `KRAKEN_BIG_PE`, or wine's own `shell32.dll` (about 10 MB) when
/// wine is installed; skipped otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_pe_opens_and_patches_quickly() {
    let big = std::env::var_os("KRAKEN_BIG_PE")
        .map(PathBuf::from)
        .or_else(|| {
            [
                "/usr/lib/wine/x86_64-windows/shell32.dll",
                "/usr/lib64/wine/x86_64-windows/shell32.dll",
                "/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/shell32.dll",
            ]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
        });
    let Some(big) = big else {
        eprintln!("skipped: no large PE (set KRAKEN_BIG_PE or install wine)");
        return;
    };
    let Some(rig) = Rig::new("big") else {
        return;
    };
    let size = std::fs::metadata(&big).map(|m| m.len()).unwrap_or(0);
    let t = Instant::now();
    let project = rig.create("proj", &big).await;
    let created = t.elapsed();
    let session = rig.open(&project).await;
    let image = std::fs::read(&big).expect("big pe");
    let info = PeInfo::parse(&image).expect("pe");
    let text = info
        .sections
        .iter()
        .find(|s| s.executable())
        .expect("a code section");
    let at = info.image_base + u64::from(text.va) + 0x100;
    let t = Instant::now();
    user(
        &rig.registry,
        &session,
        "patch_set",
        json!({"address": format!("{at:#x}"), "bytes": "90"}),
    )
    .await;
    let lint = user(&rig.registry, &session, "patch_lint", json!({})).await;
    let out = rig.path("big.dll");
    user(
        &rig.registry,
        &session,
        "patch_export",
        json!({"output_path": out.display().to_string()}),
    )
    .await;
    let patched_in = t.elapsed();
    eprintln!(
        "{} ({size} bytes): created in {created:?}, patched, linted and exported in \
         {patched_in:?}; lint {lint}",
        big.display()
    );
    let patched = std::fs::read(&out).expect("exported");
    check_pe(&image, &patched);
    assert!(
        patched_in < Duration::from_secs(30),
        "patch, lint and export took {patched_in:?}"
    );
    assert!(
        created < Duration::from_secs(300),
        "creating the project took {created:?}"
    );
}

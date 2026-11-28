//! Agent profiles: how to start each terminal agent and which environment it may see.
//!
//! KRAKEN never forwards its own secrets to an agent. The environment an agent gets is built from
//! scratch: a short allowlist of harmless variables (`PATH`, `HOME`, locale, proxy settings,
//! the agent's own config-dir variable) plus whatever the person lists for that agent in
//! `agents.toml`. Variables starting with `KRAKEN_` are never forwarded. Signing in to the agent
//! (`claude login`, `codex login`, `gemini`) is the agent's own business and works through its own
//! files under `HOME`.

use std::ffi::{OsStr, OsString};

use serde::Serialize;

/// Variables every agent may see. No API keys.
pub const BASE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "LANG",
    "LANGUAGE",
    "LC_*",
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
];

/// An agent that is installed from npm and run with Node.js.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AdapterSpec {
    /// npm package name.
    pub package: &'static str,
    /// Exact pinned version.
    pub version: &'static str,
    /// The script to run, relative to the adapter's `node_modules` directory.
    pub entry: &'static str,
    /// `package.json` that depends on exactly `package@version`.
    #[serde(skip)]
    pub package_json: &'static str,
    /// The `package-lock.json` generated for it: every transitive package with its integrity hash.
    #[serde(skip)]
    pub lockfile: &'static str,
    /// Oldest Node.js major version the package supports.
    pub min_node_major: u64,
    /// Whether the package needs npm install scripts. None of the built-in ones do, so installs
    /// always pass `--ignore-scripts`.
    pub needs_install_scripts: bool,
    /// A program on `PATH` that speaks ACP by itself, preferred over the npm copy when present
    /// (Gemini CLI: `gemini --acp`).
    pub native_binary: Option<&'static str>,
}

/// How an agent is made available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentSetup {
    /// `command` is run as is; it must be an absolute path or on `PATH` (custom agents).
    Command,
    /// Installed with npm into KRAKEN's data dir and run with Node.js.
    NodeAdapter(&'static AdapterSpec),
    /// `command` has no ACP mode and is run through `kraken agents bridge`.
    Bridge(crate::print_bridge::BridgeStyle),
}

/// How to start one agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentProfile {
    /// Short stable id (`claude`, `codex`, `gemini`, or the id of a custom agent).
    pub id: String,
    /// Name shown to people.
    pub display_name: String,
    /// One line of plain-language description.
    pub summary: String,
    /// The program to run. For npm adapters the program is the Node.js that was found, and this
    /// is only informational (`node`).
    pub command: String,
    /// Arguments after the program (after the adapter's script for npm adapters).
    pub args: Vec<String>,
    /// Extra environment variable names the agent may inherit, on top of
    /// [`BASE_ENV_ALLOWLIST`]. A trailing `*` matches a prefix.
    pub env_allowlist: Vec<String>,
    /// Fixed variables set for the agent.
    pub env: Vec<(String, String)>,
    /// How the agent is installed.
    pub setup: AgentSetup,
}

static CLAUDE: AdapterSpec = AdapterSpec {
    package: "@agentclientprotocol/claude-agent-acp",
    version: "0.89.1",
    entry: "@agentclientprotocol/claude-agent-acp/dist/index.js",
    package_json: include_str!("../adapters/claude/package.json"),
    lockfile: include_str!("../adapters/claude/package-lock.json"),
    min_node_major: 22,
    needs_install_scripts: false,
    native_binary: None,
};

static CODEX: AdapterSpec = AdapterSpec {
    package: "@agentclientprotocol/codex-acp",
    version: "2.2.2",
    entry: "@agentclientprotocol/codex-acp/dist/index.js",
    package_json: include_str!("../adapters/codex/package.json"),
    lockfile: include_str!("../adapters/codex/package-lock.json"),
    min_node_major: 20,
    needs_install_scripts: false,
    native_binary: None,
};

static GEMINI: AdapterSpec = AdapterSpec {
    package: "@google/gemini-cli",
    version: "0.62.0",
    entry: "@google/gemini-cli/bundle/gemini.js",
    package_json: include_str!("../adapters/gemini/package.json"),
    lockfile: include_str!("../adapters/gemini/package-lock.json"),
    min_node_major: 20,
    needs_install_scripts: false,
    native_binary: Some("gemini"),
};

/// The built-in profiles: Claude Code, Codex, Gemini CLI, Qwen Code and Google Antigravity.
pub fn builtin_profiles() -> Vec<AgentProfile> {
    vec![
        AgentProfile {
            id: "claude".into(),
            display_name: "Claude Code".into(),
            summary: "Anthropic's coding agent, through the claude-agent-acp adapter".into(),
            command: "node".into(),
            args: vec![],
            env_allowlist: vec!["CLAUDE_CONFIG_DIR".into()],
            env: vec![],
            setup: AgentSetup::NodeAdapter(&CLAUDE),
        },
        AgentProfile {
            id: "codex".into(),
            display_name: "Codex".into(),
            summary: "OpenAI's coding agent, through the codex-acp adapter".into(),
            command: "node".into(),
            args: vec![],
            env_allowlist: vec!["CODEX_HOME".into()],
            env: vec![],
            setup: AgentSetup::NodeAdapter(&CODEX),
        },
        AgentProfile {
            id: "gemini".into(),
            display_name: "Gemini CLI".into(),
            summary: "Google's coding agent; it speaks ACP itself (`gemini --acp`)".into(),
            command: "gemini".into(),
            args: vec!["--acp".into()],
            env_allowlist: vec!["GEMINI_CLI_HOME".into()],
            env: vec![],
            setup: AgentSetup::NodeAdapter(&GEMINI),
        },
        AgentProfile {
            id: "qwen".into(),
            display_name: "Qwen Code".into(),
            summary: "Alibaba's coding agent; it speaks ACP itself (`qwen --acp`)".into(),
            command: "qwen".into(),
            args: vec!["--acp".into()],
            env_allowlist: vec!["QWEN_HOME".into(), "DASHSCOPE_API_KEY".into()],
            env: vec![],
            setup: AgentSetup::Command,
        },
        AgentProfile {
            id: "antigravity".into(),
            display_name: "Google Antigravity".into(),
            summary: "Google's agent CLI `agy`, through KRAKEN's bridge".into(),
            command: "agy".into(),
            args: vec![],
            env_allowlist: vec![],
            env: vec![],
            setup: AgentSetup::Bridge(crate::print_bridge::BridgeStyle::Agy),
        },
    ]
}

/// The built-in profile called `id`.
pub fn builtin_profile(id: &str) -> Option<AgentProfile> {
    builtin_profiles().into_iter().find(|p| p.id == id)
}

fn allowed(name: &str, pattern: &str) -> bool {
    // Windows variable names ignore case, and the system spells them its own way (`Path`,
    // `SystemRoot`): matched exactly, those were dropped and Node.js could not even seed its
    // random number generator.
    if cfg!(windows) {
        let name = name.to_ascii_uppercase();
        let pattern = pattern.to_ascii_uppercase();
        return match pattern.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => name == pattern,
        };
    }
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == pattern,
    }
}

/// True when KRAKEN refuses to pass `name` to an agent whatever the allowlists say.
pub fn is_kraken_private(name: &str) -> bool {
    name.to_ascii_uppercase().starts_with("KRAKEN_")
}

impl AgentProfile {
    /// A profile for an agent started by `command` (custom agents, tests).
    pub fn custom(
        id: impl Into<String>,
        display_name: impl Into<String>,
        command: impl Into<String>,
        args: Vec<String>,
    ) -> Self {
        let display_name = display_name.into();
        AgentProfile {
            id: id.into(),
            summary: format!("{display_name} (custom agent)"),
            display_name,
            command: command.into(),
            args,
            env_allowlist: vec![],
            env: vec![],
            setup: AgentSetup::Command,
        }
    }

    /// Builder: allows one more inherited variable.
    #[must_use]
    pub fn allow_env(mut self, name: impl Into<String>) -> Self {
        self.env_allowlist.push(name.into());
        self
    }

    /// Builder: sets a fixed variable.
    #[must_use]
    pub fn with_env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((name.into(), value.into()));
        self
    }

    /// Applies what the person chose in the assistant settings: a model and extra arguments.
    ///
    /// How a model is asked for depends on the agent. Claude Code reads `ANTHROPIC_MODEL`,
    /// Codex takes a `-c model="..."` override and Gemini CLI takes `--model`. A custom agent
    /// has no known way, so its model is left to the agent. `extra_args` go last.
    #[must_use]
    pub fn with_choice(mut self, model: Option<&str>, extra_args: &[String]) -> Self {
        if let Some(m) = model.map(str::trim).filter(|m| !m.is_empty()) {
            match self.id.as_str() {
                "claude" => self.env.push(("ANTHROPIC_MODEL".into(), m.into())),
                "codex" => {
                    self.args.push("-c".into());
                    self.args.push(format!("model=\"{m}\""));
                }
                "gemini" | "qwen" | "antigravity" => {
                    self.args.push("--model".into());
                    self.args.push(m.into());
                }
                _ => {}
            }
        }
        self.args.extend(extra_args.iter().cloned());
        self
    }

    /// Applies a thinking effort (`off`, `low`, `medium`, `high`) where the agent supports one:
    /// Claude Code through `MAX_THINKING_TOKENS`, Codex through `model_reasoning_effort`.
    /// Gemini CLI has no such setting and is left alone.
    pub fn with_effort(mut self, effort: &str) -> Self {
        match (self.id.as_str(), effort) {
            ("claude", e @ ("off" | "low" | "medium" | "high")) => {
                let tokens = match e {
                    "off" => "0",
                    "low" => "2048",
                    "medium" => "8192",
                    _ => "24000",
                };
                self.env.push(("MAX_THINKING_TOKENS".into(), tokens.into()));
            }
            ("codex", e @ ("off" | "low" | "medium" | "high")) => {
                let level = if e == "off" { "minimal" } else { e };
                self.args.push("-c".into());
                self.args
                    .push(format!("model_reasoning_effort=\"{level}\""));
            }
            _ => {}
        }
        self
    }

    /// The environment the agent process gets, built from `parent`: only allowlisted variables
    /// (never `KRAKEN_*`), then the fixed variables of the profile.
    pub fn child_env(
        &self,
        parent: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Vec<(OsString, OsString)> {
        let mut out: Vec<(OsString, OsString)> = parent
            .into_iter()
            .filter(|(k, _)| {
                let name = k.to_string_lossy();
                !is_kraken_private(&name)
                    && (BASE_ENV_ALLOWLIST.iter().any(|p| allowed(&name, p))
                        || self.env_allowlist.iter().any(|p| allowed(&name, p)))
            })
            .collect();
        for (k, v) in &self.env {
            out.retain(|(name, _)| name != OsStr::new(k));
            out.push((OsString::from(k), OsString::from(v)));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect()
    }

    #[test]
    fn effort_reaches_the_agents_that_take_one() {
        let claude = builtin_profile("claude")
            .expect("claude")
            .with_effort("low");
        assert!(
            claude
                .env
                .contains(&("MAX_THINKING_TOKENS".into(), "2048".into()))
        );
        let codex = builtin_profile("codex").expect("codex").with_effort("off");
        assert!(
            codex
                .args
                .iter()
                .any(|a| a == "model_reasoning_effort=\"minimal\"")
        );
        let gemini = builtin_profile("gemini").expect("gemini");
        let same = gemini.clone().with_effort("high");
        assert_eq!((gemini.args, gemini.env), (same.args, same.env));
    }

    fn names(v: &[(OsString, OsString)]) -> Vec<String> {
        let mut n: Vec<_> = v
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        n.sort();
        n
    }

    #[test]
    fn secrets_and_kraken_variables_are_not_forwarded() {
        let p = builtin_profile("claude").expect("claude");
        let out = p.child_env(env(&[
            ("PATH", "/bin"),
            ("HOME", "/home/x"),
            ("LC_CTYPE", "C"),
            ("ANTHROPIC_API_KEY", "sk-secret"),
            ("OPENAI_API_KEY", "sk-other"),
            ("KRAKEN_PROVIDER_KEY", "k"),
            ("kraken_lowercase", "k"),
            ("CLAUDE_CONFIG_DIR", "/c"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
        ]));
        assert_eq!(
            names(&out),
            ["CLAUDE_CONFIG_DIR", "HOME", "LC_CTYPE", "PATH"]
        );
    }

    #[test]
    fn explicit_opt_in_forwards_a_vendor_key_but_never_kraken_ones() {
        let p = builtin_profile("codex")
            .expect("codex")
            .allow_env("OPENAI_API_KEY")
            .allow_env("KRAKEN_*");
        let out = p.child_env(env(&[
            ("OPENAI_API_KEY", "sk"),
            ("KRAKEN_RUNTIME_DIR", "/r"),
            ("HOME", "/h"),
        ]));
        assert_eq!(names(&out), ["HOME", "OPENAI_API_KEY"]);
    }

    #[test]
    fn the_runtime_directory_is_not_handed_to_agents() {
        // `XDG_RUNTIME_DIR` holds KRAKEN's daemon socket and tokens; an agent finds the daemon
        // only through the MCP server it is given, which gets the agent credential.
        let p = builtin_profile("claude").expect("claude");
        let out = p.child_env(env(&[
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("KRAKEN_RUNTIME_DIR", "/r"),
            ("HOME", "/h"),
        ]));
        assert_eq!(names(&out), ["HOME"]);
        let allow = p.clone().allow_env("KRAKEN_*");
        let out = allow.child_env(env(&[("KRAKEN_RUNTIME_DIR", "/r")]));
        assert!(out.is_empty());
    }

    #[test]
    fn the_chosen_model_and_arguments_reach_each_agent_its_own_way() {
        let extra = vec!["--flag".to_string()];
        let c = builtin_profile("claude")
            .expect("claude")
            .with_choice(Some("opus"), &extra);
        assert!(c.env.contains(&("ANTHROPIC_MODEL".into(), "opus".into())));
        assert_eq!(c.args, ["--flag"]);
        let x = builtin_profile("codex")
            .expect("codex")
            .with_choice(Some("o4"), &[]);
        assert_eq!(x.args, ["-c", "model=\"o4\""]);
        let g = builtin_profile("gemini")
            .expect("gemini")
            .with_choice(Some(" gemini-pro "), &extra);
        assert_eq!(g.args, ["--acp", "--model", "gemini-pro", "--flag"]);
        let custom = AgentProfile::custom("x", "X", "x", vec![]).with_choice(Some("m"), &[]);
        assert!(custom.args.is_empty() && custom.env.is_empty());
        let none = builtin_profile("claude")
            .expect("claude")
            .with_choice(Some("  "), &[]);
        assert!(none.env.is_empty());
    }

    #[test]
    fn fixed_variables_override_inherited_ones() {
        let p = AgentProfile::custom("x", "X", "x", vec![]).with_env("HOME", "/fixed");
        let out = p.child_env(env(&[("HOME", "/real")]));
        assert_eq!(out, env(&[("HOME", "/fixed")]));
    }

    #[test]
    fn builtin_adapters_pin_versions_and_lockfiles() {
        for p in builtin_profiles() {
            let AgentSetup::NodeAdapter(a) = p.setup else {
                continue;
            };
            assert!(
                !a.version.contains(['^', '~', '*']),
                "{} is pinned exactly",
                p.id
            );
            assert!(a.package_json.contains(a.version));
            assert!(a.package_json.contains(a.package));
            assert!(a.lockfile.contains("\"lockfileVersion\""));
            assert!(a.lockfile.contains("\"integrity\": \"sha512-"));
            assert!(!a.needs_install_scripts);
            // Every download comes from the npm registry with an integrity hash.
            for line in a.lockfile.lines().filter(|l| l.contains("\"resolved\"")) {
                assert!(line.contains("https://registry.npmjs.org/"), "{line}");
            }
        }
    }
}

//! Path policy for what an agent may point KRAKEN at.
//!
//! An agent (or the MCP surface) that asks for `project_create` or `project_open` names files the
//! engine then reads and the model sees through `read_bytes`. Approval by a person is the main
//! gate; this module is the part that does not depend on the person reading the prompt closely:
//! it refuses secrets-by-location outright (dot-directories under the home directory such as
//! `~/.ssh`, `~/.config` and `~/.gnupg`, and the kernel's `/proc`, `/sys` and `/dev`) and anything
//! that is not an ordinary file.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use kraken_proto::{ErrorCode, ProtoError};

fn refuse(what: &str, path: &Path, why: &str) -> ProtoError {
    ProtoError::new(
        ErrorCode::InvalidArgument,
        format!(
            "{what} {} is refused for agents: {why}. Next step: copy the file to a folder that \
             is not hidden and use that path, or ask the person to open it themselves (GUI, or \
             `kraken project-create --binary FILE --project-dir DIR` in a terminal) and to start \
             the MCP server on it with `kraken mcp --project DIR`",
            kraken_proto::sanitize_capped(&path.display().to_string(), 512)
        ),
    )
}

/// The current user's home directory from the environment.
pub fn home_dir() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// `path` made absolute, with every symlink of its existing part resolved, so a link cannot hide
/// a forbidden location. A missing tail is appended unresolved; `..` is refused.
fn resolve(path: &Path) -> std::io::Result<PathBuf> {
    let abs = std::path::absolute(path)?;
    if abs.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "`..` in the path",
        ));
    }
    let mut existing = abs.as_path();
    let mut tail = Vec::new();
    loop {
        match kraken_proto::fspath::canonicalize(existing) {
            Ok(mut resolved) => {
                resolved.extend(tail.iter().rev());
                return Ok(resolved);
            }
            Err(_) => match (existing.parent(), existing.file_name()) {
                (Some(parent), Some(name)) => {
                    tail.push(name.to_owned());
                    existing = parent;
                }
                _ => return Ok(abs),
            },
        }
    }
}

/// Checks `path` against the policy with an explicit `home` (tests inject one).
///
/// `what` names the argument in the message. Returns the resolved path.
pub fn check_agent_path_in(
    what: &str,
    path: &Path,
    home: Option<&Path>,
) -> Result<PathBuf, ProtoError> {
    let resolved = resolve(path).map_err(|e| refuse(what, path, &e.to_string()))?;
    if cfg!(windows) && in_user_programs(&resolved, home) {
        return Ok(resolved);
    }
    match location_problem(&resolved, home) {
        Some(why) => Err(refuse(what, path, why)),
        None => Ok(resolved),
    }
}

/// Why the resolved path `resolved` is off limits to agents, if it is.
fn location_problem(resolved: &Path, home: Option<&Path>) -> Option<&'static str> {
    if cfg!(unix) {
        for sys in ["/proc", "/sys", "/dev"] {
            if resolved.starts_with(sys) {
                return Some("it is a kernel or device file system");
            }
        }
    }
    let home = home?;
    let home = kraken_proto::fspath::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let rest = resolved.strip_prefix(&home).ok()?;
    if in_windows_temp(resolved, &home) {
        return None;
    }
    if rest
        .components()
        .any(|c| matches!(c, Component::Normal(n) if n.to_string_lossy().starts_with('.')))
    {
        return Some(
            "it is inside a hidden directory of the home directory (credentials and \
             configuration live there)",
        );
    }
    // Windows keeps settings and credentials in AppData rather than in dot folders.
    if cfg!(windows)
        && rest
            .components()
            .next()
            .is_some_and(|c| c.as_os_str().eq_ignore_ascii_case("AppData"))
    {
        return Some(
            "it is inside AppData of the home directory (settings and credentials live there)",
        );
    }
    None
}

/// What an output path is checked against: the user's home and the folders KRAKEN itself keeps
/// (its install, data and configuration directories).
#[derive(Debug, Clone, Default)]
pub struct OutputPolicy {
    /// The home directory; hidden folders (and AppData on Windows) under it are refused.
    pub home: Option<PathBuf>,
    /// KRAKEN's own directories; nothing inside them may be written, except inside the
    /// project directory when the project lives there.
    pub kraken_dirs: Vec<PathBuf>,
}

impl OutputPolicy {
    /// The policy of the current process: its home, the folder of the running executable,
    /// and the data and configuration directories from the environment.
    pub fn current() -> Self {
        Self::from_env(&|k| std::env::var_os(k), std::env::current_exe().ok())
    }

    /// [`current`](Self::current) with an injectable environment and executable path.
    pub fn from_env(env: &dyn Fn(&str) -> Option<OsString>, exe: Option<PathBuf>) -> Self {
        let abs = |k: &str| {
            env(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        let home = abs(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
        let mut dirs = Vec::new();
        if let Some(dir) = exe.as_deref().and_then(Path::parent) {
            dirs.push(dir.to_path_buf());
        }
        // The places kraken-host keeps its data and configuration.
        if let Some(x) = abs("XDG_DATA_HOME") {
            dirs.push(x.join("kraken"));
        }
        if let Some(x) = abs("XDG_CONFIG_HOME") {
            dirs.push(x.join("kraken"));
        }
        // The configuration file itself: its folder may be any ordinary one.
        if let Some(c) = abs("KRAKEN_CONFIG") {
            dirs.push(c);
        }
        if cfg!(windows) {
            for k in ["LOCALAPPDATA", "APPDATA"] {
                if let Some(x) = abs(k) {
                    dirs.push(x.join("kraken"));
                }
            }
        }
        if let Some(h) = &home {
            dirs.push(h.join(".local/share/kraken"));
            dirs.push(h.join(".config/kraken"));
        }
        OutputPolicy {
            home,
            kraken_dirs: dirs,
        }
    }
}

/// A file an agent asks KRAKEN to write for the open project.
#[derive(Debug, Clone, Copy)]
pub struct OutputTarget<'a> {
    /// The argument name, for messages.
    pub what: &'a str,
    /// The requested path (absolute).
    pub path: &'a Path,
    /// The project's binary, which is never overwritten.
    pub binary: &'a Path,
    /// The project directory.
    pub project_dir: &'a Path,
    /// Entries of the project directory KRAKEN keeps there (database, metadata, engine state);
    /// a name also covers `<name>-...` (SQLite's `-wal` and `-shm` files).
    pub reserved: &'a [&'a str],
    /// The caller passed an explicit overwrite.
    pub overwrite: bool,
}

fn refuse_output(t: &OutputTarget<'_>, why: &str) -> ProtoError {
    ProtoError::new(
        ErrorCode::InvalidArgument,
        format!(
            "{} {} is refused: {why}. Next step: choose a new file name in an ordinary folder, \
             or a relative path (it is placed in the project directory)",
            t.what,
            kraken_proto::sanitize_capped(&t.path.display().to_string(), 512)
        ),
    )
}

/// Refuses an output path that is the project's own binary, for every caller: the project is
/// tied to that file's hash and the export reads it.
pub fn check_not_input_binary(t: &OutputTarget<'_>) -> Result<(), ProtoError> {
    let same = match (resolve(t.path), resolve(t.binary)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same {
        return Err(refuse_output(
            t,
            "it is the program's original binary, which the project reads and KRAKEN never \
             overwrites",
        ));
    }
    Ok(())
}

/// Checks an output path an agent (or the MCP surface) gave: not the project's binary, not a
/// hidden or system location, not inside KRAKEN's own install, data or configuration folders
/// nor the project directory's own files, and not an existing file unless `overwrite` was
/// given. Returns the resolved path to write to.
pub fn check_agent_output(
    t: &OutputTarget<'_>,
    policy: &OutputPolicy,
) -> Result<PathBuf, ProtoError> {
    check_not_input_binary(t)?;
    let resolved = resolve(t.path).map_err(|e| refuse_output(t, &e.to_string()))?;
    let canon = |p: &Path| resolve(p).unwrap_or_else(|_| p.to_path_buf());
    if let Ok(rest) = resolved.strip_prefix(canon(t.project_dir)) {
        let Some(first) = rest.components().next() else {
            return Err(refuse_output(t, "it is the project directory"));
        };
        let first = first.as_os_str().to_string_lossy();
        if t.reserved.iter().filter(|r| !r.is_empty()).any(|r| {
            first.eq_ignore_ascii_case(r)
                || first
                    .to_ascii_lowercase()
                    .starts_with(&format!("{}-", r.to_ascii_lowercase()))
        }) {
            return Err(refuse_output(
                t,
                "KRAKEN keeps its own project files there (database, metadata, engine state)",
            ));
        }
    } else {
        if let Some(why) = location_problem(&resolved, policy.home.as_deref()) {
            return Err(refuse_output(t, why));
        }
        if policy
            .kraken_dirs
            .iter()
            .any(|d| resolved.starts_with(canon(d)))
        {
            return Err(refuse_output(
                t,
                "it is inside a folder KRAKEN keeps for its own program, data or settings",
            ));
        }
    }
    if !t.overwrite && std::fs::symlink_metadata(&resolved).is_ok() {
        return Err(refuse_output(
            t,
            "a file already exists there; pass overwrite to replace it",
        ));
    }
    Ok(resolved)
}

/// True for a path under `AppData\Local\Programs` of the home directory, where per-user
/// Windows applications install; agents may read programs there, never write.
fn in_user_programs(resolved: &Path, home: Option<&Path>) -> bool {
    let Some(home) = home else {
        return false;
    };
    let home = kraken_proto::fspath::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let Ok(rest) = resolved.strip_prefix(&home) else {
        return false;
    };
    let mut parts = rest.components();
    ["AppData", "Local", "Programs"].iter().all(|want| {
        parts
            .next()
            .is_some_and(|c| c.as_os_str().eq_ignore_ascii_case(want))
    }) && parts.next().is_some()
}

/// True for a path in the temporary folder on Windows, which lies inside the home directory
/// (`AppData\Local\Temp`) but holds no settings or credentials. A home directory that is itself
/// inside the temporary folder gets no exception: its hidden folders are refused as anywhere.
fn in_windows_temp(resolved: &Path, home: &Path) -> bool {
    cfg!(windows)
        && kraken_proto::fspath::canonicalize(std::env::temp_dir())
            .is_ok_and(|t| resolved.starts_with(&t) && !home.starts_with(&t))
}

/// [`check_agent_path_in`] with the home directory of the current user.
pub fn check_agent_path(what: &str, path: &Path) -> Result<PathBuf, ProtoError> {
    check_agent_path_in(what, path, home_dir().as_deref())
}

/// Requires `path` to be an ordinary file (not a FIFO, device or directory); symlinks are
/// followed first.
pub fn ensure_regular_file(path: &Path) -> Result<(), ProtoError> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => Ok(()),
        Ok(_) => Err(ProtoError::new(
            ErrorCode::InvalidArgument,
            format!("{} is not an ordinary file", path.display()),
        )),
        Err(e) => Err(ProtoError::new(
            if e.kind() == std::io::ErrorKind::NotFound {
                ErrorCode::NotFound
            } else {
                ErrorCode::Internal
            },
            format!("cannot open binary {}: {e}", path.display()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_directories_under_home_are_refused() {
        let t = tempfile::tempdir().expect("tempdir");
        let home = t.path().join("home");
        std::fs::create_dir_all(home.join(".ssh")).expect("mkdir");
        std::fs::create_dir_all(home.join("work/.cache")).expect("mkdir");
        std::fs::write(home.join(".ssh/id_ed25519"), b"key").expect("write");
        std::fs::write(home.join("work/prog.bin"), b"elf").expect("write");

        assert!(check_agent_path_in("binary", &home.join("work/prog.bin"), Some(&home)).is_ok());
        for bad in [
            home.join(".ssh/id_ed25519"),
            home.join(".config/kraken/secrets.toml"),
            home.join("work/.cache/x"),
        ] {
            let e = check_agent_path_in("binary", &bad, Some(&home)).unwrap_err();
            assert_eq!(e.code, ErrorCode::InvalidArgument, "{bad:?}");
            assert!(e.message.contains("hidden directory"), "{}", e.message);
        }
        // Outside the home directory, dots are fine (temporary directories are often hidden).
        assert!(check_agent_path_in("binary", Path::new("/tmp/.x/prog"), Some(&home)).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_and_dotdot_cannot_hide_a_forbidden_path() {
        let t = tempfile::tempdir().expect("tempdir");
        let home = t.path().join("home");
        std::fs::create_dir_all(home.join(".gnupg")).expect("mkdir");
        std::fs::write(home.join(".gnupg/key"), b"k").expect("write");
        let link = t.path().join("innocent");
        std::os::unix::fs::symlink(home.join(".gnupg/key"), &link).expect("symlink");
        assert!(check_agent_path_in("binary", &link, Some(&home)).is_err());
        let dotdot = home.join("a/../.gnupg/key");
        assert!(check_agent_path_in("binary", &dotdot, Some(&home)).is_err());
        for p in ["/proc/self/environ", "/dev/zero", "/sys/kernel/notes"] {
            assert!(
                check_agent_path_in("binary", Path::new(p), None).is_err(),
                "{p}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn per_user_programs_are_recognised() {
        let dir = tempfile::tempdir().unwrap();
        let home = kraken_proto::fspath::canonicalize(dir.path()).unwrap();
        let app = home.join("appdata/Local/Programs/Tool/tool.exe");
        assert!(in_user_programs(&app, Some(&home)));
        assert!(!in_user_programs(
            &home.join("AppData/Local/Programs"),
            Some(&home)
        ));
        assert!(!in_user_programs(
            &home.join("AppData/Roaming/Tool/tool.exe"),
            Some(&home)
        ));
        assert!(!in_user_programs(&app, None));
    }

    #[test]
    fn only_ordinary_files_pass() {
        let t = tempfile::tempdir().expect("tempdir");
        let f = t.path().join("f");
        std::fs::write(&f, b"x").expect("write");
        assert!(ensure_regular_file(&f).is_ok());
        assert!(ensure_regular_file(t.path()).is_err());
        assert!(ensure_regular_file(Path::new("/dev/zero")).is_err());
        assert_eq!(
            ensure_regular_file(&t.path().join("missing"))
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
    }

    /// A home, a KRAKEN data folder holding the project, a binary and an outside work folder.
    struct Layout {
        _t: tempfile::TempDir,
        home: PathBuf,
        data: PathBuf,
        project: PathBuf,
        binary: PathBuf,
        work: PathBuf,
    }

    fn layout() -> Layout {
        let t = tempfile::tempdir().expect("tempdir");
        let root = kraken_proto::fspath::canonicalize(t.path()).expect("canonical");
        let home = root.join("home");
        let data = root.join("data").join("kraken");
        let project = data.join("projects").join("p");
        let work = home.join("work");
        for d in [&home.join(".ssh"), &project.join("ghidra"), &work] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        let binary = work.join("prog.exe");
        std::fs::write(&binary, b"MZ").expect("write");
        Layout {
            _t: t,
            home,
            data,
            project,
            binary,
            work,
        }
    }

    const RESERVED: &[&str] = &["meta.json", "project.kraken.sqlite", "ghidra"];

    fn check(l: &Layout, path: &Path, overwrite: bool) -> Result<PathBuf, ProtoError> {
        let policy = OutputPolicy {
            home: Some(l.home.clone()),
            kraken_dirs: vec![l.data.clone()],
        };
        let t = OutputTarget {
            what: "output_path",
            path,
            binary: &l.binary,
            project_dir: &l.project,
            reserved: RESERVED,
            overwrite,
        };
        check_agent_output(&t, &policy)
    }

    #[test]
    fn agent_output_paths_follow_the_policy() {
        let l = layout();
        // New files in an ordinary folder or in the project directory are fine.
        assert!(check(&l, &l.work.join("patched.exe"), false).is_ok());
        assert!(check(&l, &l.project.join("out/patched.exe"), false).is_ok());

        let refused = |p: &Path, overwrite: bool, needle: &str| {
            let e = check(&l, p, overwrite).unwrap_err();
            assert_eq!(e.code, ErrorCode::InvalidArgument, "{p:?}");
            assert!(e.message.contains(needle), "{p:?}: {}", e.message);
            assert!(e.message.contains("Next step"), "{}", e.message);
        };
        refused(&l.binary, true, "original binary");
        refused(
            &l.home.join(".ssh/authorized_keys"),
            true,
            "hidden directory",
        );
        refused(&l.data.join("integrations/x.dll"), true, "KRAKEN keeps");
        refused(&l.project.join("meta.json"), true, "project files");
        refused(
            &l.project.join("project.kraken.sqlite-wal"),
            true,
            "project files",
        );
        refused(&l.project.join("ghidra/state"), true, "project files");
        refused(&l.project, true, "project directory");
        // Windows makes a path absolute lexically, which removes `..` before the check.
        if cfg!(unix) {
            refused(&l.work.join("a/../x"), false, "`..`");
        }

        // An existing file needs overwrite.
        std::fs::write(l.work.join("old.exe"), b"x").expect("write");
        refused(&l.work.join("old.exe"), false, "already exists");
        assert!(check(&l, &l.work.join("old.exe"), true).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_the_binary_is_still_the_binary() {
        let l = layout();
        let link = l.work.join("link.exe");
        std::os::unix::fs::symlink(&l.binary, &link).expect("symlink");
        let t = OutputTarget {
            what: "output_path",
            path: &link,
            binary: &l.binary,
            project_dir: &l.project,
            reserved: RESERVED,
            overwrite: true,
        };
        assert!(check_not_input_binary(&t).is_err());
        assert!(check(&l, &link, true).is_err());
    }

    #[test]
    fn the_policy_names_krakens_own_folders() {
        let (home, data, config, exe) = if cfg!(windows) {
            ("C:\\u", "C:\\d", "C:\\c", "C:\\k\\bin\\kraken.exe")
        } else {
            ("/u", "/d", "/c", "/k/bin/kraken")
        };
        let env = |k: &str| match k {
            "HOME" | "USERPROFILE" => Some(OsString::from(home)),
            "XDG_DATA_HOME" => Some(OsString::from(data)),
            "XDG_CONFIG_HOME" => Some(OsString::from(config)),
            _ => None,
        };
        let p = OutputPolicy::from_env(&env, Some(PathBuf::from(exe)));
        assert_eq!(p.home.as_deref(), Some(Path::new(home)));
        for want in [
            Path::new(exe).parent().expect("parent").to_path_buf(),
            Path::new(data).join("kraken"),
            Path::new(config).join("kraken"),
        ] {
            assert!(
                p.kraken_dirs.contains(&want),
                "{want:?} in {:?}",
                p.kraken_dirs
            );
        }
    }
}

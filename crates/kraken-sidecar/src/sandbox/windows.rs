//! The Windows spawner: a restricted, Low integrity token, a job object and process mitigations
//! (see the module documentation of [`super`] for what each guarantees). The protocol runs over
//! the child's stdin and stdout pipes; stderr goes to the log.

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::Arc;

use tokio::sync::watch;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
    ERROR_PATH_NOT_FOUND, HANDLE, HANDLE_FLAG_INHERIT, HLOCAL, LocalFree, SetHandleInformation,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, CONTAINER_INHERIT_ACE, CreateRestrictedToken, CreateWellKnownSid,
    DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE, GetAce, GetSecurityDescriptorSacl,
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LABEL_SECURITY_INFORMATION,
    OBJECT_INHERIT_ACE, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES,
    SYSTEM_MANDATORY_LABEL_ACE, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenGroups,
    TokenIntegrityLevel, TokenUser, WinLowLabelSid,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
    DETACHED_PROCESS, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetCurrentProcess, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
    PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::winpolicy::{
    self, Applied, JobPolicy, LOW_LABEL_SDDL, deny_only, env_block, job_policy, mitigations,
    wide_nul,
};
use super::{ConfinementReport, ExitInfo, SpawnSpec};
use crate::error::SidecarError;
use crate::log::LogSink;

/// The parent's end of the child's stdout (protocol frames from the child).
pub type WinStdout = tokio::fs::File;
/// The parent's end of the child's stdin (protocol frames to the child).
pub type WinStdin = tokio::fs::File;

/// `SECURITY_MANDATORY_LOW_RID`.
const LOW_RID: u32 = 0x1000;
/// `SYSTEM_MANDATORY_LABEL_ACE_TYPE`.
const MANDATORY_LABEL_ACE_TYPE: u8 = 0x11;
/// `INHERIT_ONLY_ACE`: the entry does not apply to the object itself.
const INHERIT_ONLY_ACE: u8 = 0x08;
/// `SYSTEM_MANDATORY_LABEL_NO_WRITE_UP`.
const NO_WRITE_UP: u32 = 0x1;
/// `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`.
const CHILD_PROCESS_RESTRICTED: u32 = 0x1;

/// A running confined child. Dropping it (the last handle to its job) kills the child.
#[derive(Debug)]
pub struct WinSandbox {
    pid: u32,
    job: Arc<Job>,
    exit: watch::Receiver<Option<ExitInfo>>,
    report: ConfinementReport,
}

impl WinSandbox {
    /// Spawns `spec` in the Windows sandbox. When the sandbox cannot be set up, fails with
    /// [`SidecarError::Confinement`], unless `allow_unconfined` is set: then the child runs with
    /// the caller's token, in a kill-on-close job, and the report says it is unconfined.
    pub fn spawn(
        spec: SpawnSpec,
        log: &LogSink,
    ) -> Result<(WinSandbox, WinStdout, WinStdin), SidecarError> {
        let policy = job_policy(&spec.options);
        let confined = prepare(&spec, &policy);
        let (token, job, ui) = match confined {
            Ok(Prepared { token, job, ui }) => (Some(token), job, ui),
            Err(f) if spec.options.allow_unconfined => {
                tracing::warn!(
                    program = %spec.program.display(),
                    "running without the Windows sandbox (allow_unconfined): {}: {}",
                    f.step,
                    f.err
                );
                let (job, ui) = Job::create(&policy)
                    .or_else(|_| {
                        Job::create(&JobPolicy {
                            limit_flags: winpolicy::JOB_LIMIT_KILL_ON_JOB_CLOSE,
                            active_processes: 0,
                            process_memory: 0,
                            ui: 0,
                        })
                    })
                    .map_err(|f| SidecarError::io("creating the sidecar job object", f.err))?;
                (None, job, ui)
            }
            Err(f) => {
                return Err(SidecarError::Confinement(winpolicy::refusal(
                    &spec.program,
                    f.step,
                    &f.err,
                )));
            }
        };
        let started =
            start(&spec, token.as_ref(), &job, &spec.options).or_else(|e| match (&e, &token) {
                (Start::Confinement(f), Some(_)) if spec.options.allow_unconfined => {
                    tracing::warn!(
                        program = %spec.program.display(),
                        "running without the Windows sandbox (allow_unconfined): {}: {}",
                        f.step,
                        f.err
                    );
                    start(&spec, None, &job, &spec.options)
                }
                _ => Err(e),
            });
        let (child, used_token) = match started {
            Ok(c) => c,
            Err(Start::Spawn(e)) => {
                return Err(SidecarError::Spawn(format!(
                    "{}: {e}",
                    spec.program.display()
                )));
            }
            Err(Start::Confinement(f)) => {
                return Err(SidecarError::Confinement(winpolicy::refusal(
                    &spec.program,
                    f.step,
                    &f.err,
                )));
            }
        };
        let report = winpolicy::report(&Applied {
            restricted_token: used_token,
            low_integrity: used_token,
            job: Some(job.policy),
            ui_restricted: ui,
        });
        let Child {
            pid,
            process,
            stdin,
            stdout,
            stderr,
        } = child;
        let sink = log.clone();
        std::thread::Builder::new()
            .name("kraken-sidecar-stderr".into())
            .spawn(move || sink.pump(File::from(stderr)))
            .map_err(|e| SidecarError::io("starting the sidecar log thread", e))?;
        let (exit_tx, exit_rx) = watch::channel(None);
        std::thread::Builder::new()
            .name("kraken-sidecar-exit".into())
            .spawn(move || {
                let _ = exit_tx.send(Some(wait_exit(&process)));
            })
            .map_err(|e| SidecarError::io("starting the sidecar exit watch", e))?;
        Ok((
            WinSandbox {
                pid,
                job: Arc::new(job),
                exit: exit_rx,
                report,
            },
            tokio::fs::File::from_std(File::from(stdout)),
            tokio::fs::File::from_std(File::from(stdin)),
        ))
    }

    /// The child's process id.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// What confinement was applied.
    pub fn report(&self) -> &ConfinementReport {
        &self.report
    }

    /// A receiver that turns `Some` when the child has exited.
    pub fn exit_watch(&self) -> watch::Receiver<Option<ExitInfo>> {
        self.exit.clone()
    }

    /// Terminates the whole job.
    pub fn kill(&self) {
        self.job.terminate();
    }
}

/// This crate's own tests under Wine: Wine stores neither integrity levels nor labels, so the
/// tests let the setup go on past those two checks to exercise the rest (the restricted token,
/// `CreateProcessAsUserW`, the attribute list, the job). Never set outside `cfg(test)`.
#[cfg(test)]
static WINE_TOLERATED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn wine_tolerated() -> bool {
    #[cfg(test)]
    {
        WINE_TOLERATED.load(std::sync::atomic::Ordering::SeqCst)
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// A step of the sandbox setup that failed.
#[derive(Debug)]
struct Failure {
    step: &'static str,
    err: io::Error,
}

fn fail(step: &'static str) -> Failure {
    Failure {
        step,
        err: io::Error::last_os_error(),
    }
}

fn check(ok: i32, step: &'static str) -> Result<(), Failure> {
    if ok == 0 { Err(fail(step)) } else { Ok(()) }
}

struct Prepared {
    token: OwnedHandle,
    job: Job,
    ui: bool,
}

/// Everything that must be in place before the child starts: its token, the Low labels on its
/// writable directories and its job.
fn prepare(spec: &SpawnSpec, policy: &JobPolicy) -> Result<Prepared, Failure> {
    let token = restricted_low_token()?;
    for dir in spec.read_write.iter().chain(&spec.options.extra_read_write) {
        match grant_low_write(dir) {
            Err(_) if dir.exists() && wine_tolerated() => {}
            r => r?,
        }
    }
    let (job, ui) = Job::create(policy)?;
    Ok(Prepared { token, job, ui })
}

/// A primary token derived from the caller's: every privilege but change-notify removed, the
/// administrative groups deny-only, integrity Low. It is a restricted version of the caller's
/// own token, so starting a process with it needs no privilege.
fn restricted_low_token() -> Result<OwnedHandle, Failure> {
    let mut own: HANDLE = null_mut();
    // SAFETY: the pseudo handle of the current process is always valid; `own` receives a new
    // handle that is wrapped right after.
    check(
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                &mut own,
            )
        },
        "opening the process token",
    )?;
    // SAFETY: `own` is a live handle that nothing else owns.
    let own = unsafe { OwnedHandle::from_raw_handle(own) };
    let groups = token_info(&own, TokenGroups, "reading the token groups")?;
    // SAFETY: GetTokenInformation(TokenGroups) filled the buffer with a TOKEN_GROUPS whose
    // `Groups` array holds `GroupCount` entries; the buffer is 8-byte aligned and outlives
    // `list`.
    let list = unsafe {
        let g = &*groups.as_ptr().cast::<TOKEN_GROUPS>();
        std::slice::from_raw_parts(g.Groups.as_ptr(), g.GroupCount as usize)
    };
    let deny: Vec<SID_AND_ATTRIBUTES> = list
        .iter()
        .filter(|g| sid_string(g.Sid).is_some_and(|s| deny_only(&s, g.Attributes)))
        .map(|g| SID_AND_ATTRIBUTES {
            Sid: g.Sid,
            Attributes: 0,
        })
        .collect();
    let mut restricted: HANDLE = null_mut();
    // SAFETY: `deny` points at SIDs inside `groups`, alive for the call; the new token handle is
    // wrapped right after.
    check(
        unsafe {
            CreateRestrictedToken(
                own.as_raw_handle(),
                DISABLE_MAX_PRIVILEGE,
                deny.len() as u32,
                if deny.is_empty() {
                    null()
                } else {
                    deny.as_ptr()
                },
                0,
                null(),
                0,
                null(),
                &mut restricted,
            )
        },
        "creating the restricted token",
    )?;
    // SAFETY: `restricted` is a live handle that nothing else owns.
    let restricted = unsafe { OwnedHandle::from_raw_handle(restricted) };

    let mut sid = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let mut size = SECURITY_MAX_SID_SIZE;
    // SAFETY: `sid` is a 4-byte aligned buffer of SECURITY_MAX_SID_SIZE bytes.
    check(
        unsafe {
            CreateWellKnownSid(
                WinLowLabelSid,
                null_mut(),
                sid.as_mut_ptr().cast(),
                &mut size,
            )
        },
        "building the Low integrity SID",
    )?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: sid.as_mut_ptr().cast(),
            Attributes: winpolicy::SE_GROUP_INTEGRITY,
        },
    };
    // SAFETY: `label` and the SID it points at are alive for the call; the length covers both.
    check(
        unsafe {
            SetTokenInformation(
                restricted.as_raw_handle(),
                TokenIntegrityLevel,
                std::ptr::addr_of!(label).cast(),
                size_of::<TOKEN_MANDATORY_LABEL>() as u32 + size,
            )
        },
        "lowering the token to Low integrity",
    )?;
    // Read it back: the report must not claim an integrity level the system did not set.
    match integrity_rid(&restricted) {
        Some(LOW_RID) => Ok(restricted),
        _ if wine_tolerated() => Ok(restricted),
        other => Err(Failure {
            step: "lowering the token to Low integrity",
            err: io::Error::other(format!(
                "the token reports integrity {other:?} instead of Low"
            )),
        }),
    }
}

/// `GetTokenInformation` into an 8-byte aligned buffer.
fn token_info(token: &OwnedHandle, class: i32, step: &'static str) -> Result<Vec<u64>, Failure> {
    let mut len = 0u32;
    // SAFETY: a size query with no buffer.
    let ok = unsafe { GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &mut len) };
    if ok == 0
        && io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
    {
        return Err(fail(step));
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
    // SAFETY: `buf` holds at least `len` bytes.
    check(
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut len,
            )
        },
        step,
    )?;
    Ok(buf)
}

/// The integrity RID of the calling process's token (0x1000 Low, 0x2000 Medium, 0x3000 High),
/// for probes that check the sandbox from inside.
pub fn process_integrity_rid() -> Option<u32> {
    let mut own: HANDLE = null_mut();
    // SAFETY: the pseudo handle of the current process is always valid; `own` is wrapped right
    // after a successful call.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut own) } == 0 {
        return None;
    }
    // SAFETY: `own` is a live handle that nothing else owns.
    integrity_rid(&unsafe { OwnedHandle::from_raw_handle(own) })
}

/// The integrity RID of `token`.
fn integrity_rid(token: &OwnedHandle) -> Option<u32> {
    let buf = token_info(token, TokenIntegrityLevel, "reading the integrity level").ok()?;
    // SAFETY: the buffer holds a TOKEN_MANDATORY_LABEL whose SID lies inside it; the sub
    // authority index is the last one the SID has.
    unsafe {
        let label = &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
        last_sub_authority(label.Label.Sid)
    }
}

/// The last sub-authority of a valid SID.
///
/// # Safety
/// `sid` must point at a valid SID.
unsafe fn last_sub_authority(sid: PSID) -> Option<u32> {
    // SAFETY: the caller guarantees a valid SID; the index is below its sub-authority count.
    unsafe {
        let count = *GetSidSubAuthorityCount(sid);
        if count == 0 {
            return None;
        }
        Some(*GetSidSubAuthority(sid, u32::from(count) - 1))
    }
}

/// The string form (`S-1-5-32-544`) of a SID.
fn sid_string(sid: PSID) -> Option<String> {
    let mut text: *mut u16 = null_mut();
    // SAFETY: `sid` comes from the token's group list; the returned string is freed below.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 || text.is_null() {
            return None;
        }
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text as HLOCAL);
        Some(s)
    }
}

/// Lets a Low integrity process write `dir` and everything created in it, by giving it an
/// inheritable Low mandatory label (existing contents inherit it too). A directory that already
/// carries one is left alone.
fn grant_low_write(dir: &Path) -> Result<(), Failure> {
    let path = wide_nul(dir.as_os_str());
    if has_low_label(&path) {
        return Ok(());
    }
    match set_low_label(dir, &path) {
        // Changing a label takes WRITE_OWNER, which a folder made under a drive's root (C:\RE)
        // does not give its creator: the root grants Modify only. The owner may always change
        // the DACL, so it grants itself WRITE_OWNER on this one directory and tries again.
        Err(f) if f.err.kind() == io::ErrorKind::PermissionDenied => {
            if allow_owner_relabel(&path).is_err() {
                return Err(f);
            }
            set_low_label(dir, &path)
        }
        r => r,
    }
}

/// Gives the current user WRITE_OWNER on the object at `path` (NUL-terminated), not inherited.
fn allow_owner_relabel(path: &[u16]) -> Result<(), Failure> {
    let step = "letting the owner relabel a writable directory";
    const WRITE_OWNER: u32 = 0x0008_0000;
    let mut own: HANDLE = null_mut();
    // SAFETY: the pseudo handle of the current process is always valid; `own` is wrapped right
    // after a successful call.
    check(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut own) },
        step,
    )?;
    // SAFETY: `own` is a live handle that nothing else owns.
    let own = unsafe { OwnedHandle::from_raw_handle(own) };
    let user = token_info(&own, TokenUser, step)?;
    // SAFETY: GetTokenInformation(TokenUser) filled the 8-byte aligned buffer with a TOKEN_USER
    // whose SID lies inside it; the buffer outlives every use of `sid`.
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `path` is NUL-terminated; `dacl` points into `sd`, freed below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(Failure {
            step,
            err: io::Error::from_raw_os_error(rc as i32),
        });
    }
    let access = EXPLICIT_ACCESS_W {
        grfAccessPermissions: WRITE_OWNER,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: 0,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: sid.cast(),
        },
    };
    let mut merged: *mut ACL = null_mut();
    // SAFETY: `access` names a SID alive for the call; `dacl` is the object's DACL inside `sd`
    // (or null); `merged` is allocated by the call and freed below, as is `sd`.
    let rc = unsafe {
        let mut rc = SetEntriesInAclW(1, &access, dacl, &mut merged);
        if rc == 0 {
            rc = SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                merged,
                null(),
            );
        }
        if !merged.is_null() {
            LocalFree(merged as HLOCAL);
        }
        LocalFree(sd as HLOCAL);
        rc
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(Failure {
            step,
            err: io::Error::from_raw_os_error(rc as i32),
        })
    }
}

/// Sets the inheritable Low label on `dir` (`path` is its NUL-terminated wide form).
fn set_low_label(dir: &Path, path: &[u16]) -> Result<(), Failure> {
    let step = "labelling a writable directory for Low integrity";
    let sddl = wide_nul(OsStr::new(LOW_LABEL_SDDL));
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sddl` is NUL-terminated; the descriptor is freed below.
    check(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        },
        step,
    )?;
    let mut present = 0;
    let mut defaulted = 0;
    let mut sacl: *mut ACL = null_mut();
    // SAFETY: `sd` is the descriptor built above; `sacl` points into it.
    let rc = unsafe {
        if GetSecurityDescriptorSacl(sd, &mut present, &mut sacl, &mut defaulted) == 0 {
            Err(fail(step))
        } else {
            let rc = SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                LABEL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null(),
                sacl,
            );
            if rc == 0 {
                Ok(())
            } else {
                Err(Failure {
                    step,
                    err: io::Error::from_raw_os_error(rc as i32),
                })
            }
        }
    };
    // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(sd as HLOCAL) };
    rc.map_err(|f| Failure {
        step: f.step,
        err: io::Error::new(f.err.kind(), format!("{}: {}", dir.display(), f.err)),
    })
}

/// Whether the object at `path` (NUL-terminated) has an inheritable no-write-up label at Low.
fn has_low_label(path: &[u16]) -> bool {
    let mut sacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `path` is NUL-terminated; `sacl` points into `sd`, which is freed below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sacl,
            &mut sd,
        )
    };
    if rc != 0 {
        return false;
    }
    let mut found = false;
    if !sacl.is_null() {
        // SAFETY: `sacl` is a valid ACL inside `sd`; every ACE pointer GetAce returns lies in it,
        // and a mandatory label ACE has the SID at `SidStart`.
        unsafe {
            for i in 0..u32::from((*sacl).AceCount) {
                let mut ace: *mut c_void = null_mut();
                if GetAce(sacl, i, &mut ace) == 0 {
                    continue;
                }
                let header = &*ace.cast::<ACE_HEADER>();
                let inherit = (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8;
                if header.AceType != MANDATORY_LABEL_ACE_TYPE
                    || header.AceFlags & inherit != inherit
                    || header.AceFlags & INHERIT_ONLY_ACE != 0
                {
                    continue;
                }
                let label = &*ace.cast::<SYSTEM_MANDATORY_LABEL_ACE>();
                let sid = std::ptr::addr_of!(label.SidStart)
                    .cast_mut()
                    .cast::<c_void>();
                if label.Mask & NO_WRITE_UP != 0 && last_sub_authority(sid) == Some(LOW_RID) {
                    found = true;
                }
            }
        }
    }
    if !sd.is_null() {
        // SAFETY: allocated by GetNamedSecurityInfoW.
        unsafe { LocalFree(sd as HLOCAL) };
    }
    found
}

/// The child's job object. Closing the last handle kills every process in it.
#[derive(Debug)]
struct Job {
    handle: OwnedHandle,
    policy: JobPolicy,
}

impl Job {
    /// A job with `policy`; the bool says whether the UI restrictions took (they are reported,
    /// not required).
    fn create(policy: &JobPolicy) -> Result<(Job, bool), Failure> {
        // SAFETY: null attributes and name create a private, non-inheritable job.
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        if raw.is_null() {
            return Err(fail("creating the job object"));
        }
        // SAFETY: `raw` is a live handle that nothing else owns.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        // SAFETY: plain data; all-zero is a valid initial state.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = policy.limit_flags;
        info.BasicLimitInformation.ActiveProcessLimit = policy.active_processes;
        info.ProcessMemoryLimit = usize::try_from(policy.process_memory).unwrap_or(usize::MAX);
        // SAFETY: `info` is valid for the stated size.
        check(
            unsafe {
                SetInformationJobObject(
                    raw,
                    JobObjectExtendedLimitInformation,
                    std::ptr::addr_of!(info).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            },
            "setting the job limits",
        )?;
        let ui = policy.ui != 0 && {
            let r = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: policy.ui,
            };
            // SAFETY: `r` is valid for the stated size.
            unsafe {
                SetInformationJobObject(
                    raw,
                    JobObjectBasicUIRestrictions,
                    std::ptr::addr_of!(r).cast(),
                    size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                ) != 0
            }
        };
        Ok((
            Job {
                handle,
                policy: *policy,
            },
            ui,
        ))
    }

    fn terminate(&self) {
        // SAFETY: `handle` is a live job handle.
        unsafe {
            TerminateJobObject(self.handle.as_raw_handle(), 1);
        }
    }
}

/// A started child.
struct Child {
    pid: u32,
    process: OwnedHandle,
    stdin: OwnedHandle,
    stdout: OwnedHandle,
    stderr: OwnedHandle,
}

enum Start {
    /// The program could not be found or run at all.
    Spawn(io::Error),
    /// The sandbox (token or job) got in the way.
    Confinement(Failure),
}

/// A pipe as (read end, write end), neither inheritable.
fn pipe() -> Result<(OwnedHandle, OwnedHandle), Failure> {
    let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
    // SAFETY: both handles are wrapped right after a successful call.
    check(
        unsafe { CreatePipe(&mut r, &mut w, null(), 0) },
        "creating a pipe",
    )?;
    // SAFETY: fresh handles nothing else owns.
    unsafe {
        Ok((
            OwnedHandle::from_raw_handle(r),
            OwnedHandle::from_raw_handle(w),
        ))
    }
}

/// An initialized attribute list; deleted on drop.
struct Attributes {
    buf: Vec<u64>,
}

impl Attributes {
    fn new(count: u32) -> Result<Attributes, Failure> {
        let mut size = 0usize;
        // SAFETY: a size query with a null list.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        let mut buf = vec![0u64; size.div_ceil(8).max(1)];
        // SAFETY: `buf` holds `size` bytes, 8-byte aligned.
        check(
            unsafe {
                InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &mut size)
            },
            "preparing the process attributes",
        )?;
        Ok(Attributes { buf })
    }

    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }

    /// Sets one attribute; `value` must outlive the process creation.
    fn set<T>(&mut self, attribute: usize, value: &T, len: usize) -> bool {
        // SAFETY: `value` points at `len` readable bytes that the caller keeps alive.
        unsafe {
            UpdateProcThreadAttribute(
                self.list(),
                0,
                attribute,
                std::ptr::from_ref(value).cast(),
                len,
                null_mut(),
                null(),
            ) != 0
        }
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: the list was initialized in `new`.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

/// Starts the child suspended with `token` (or the caller's token when `None`), only its three
/// pipe ends inherited, puts it in `job` and lets it run. With a token, the mitigation and
/// child-process policies are asked for too; a system that rejects them gets a second try
/// without (the job's one-process limit stays).
fn start(
    spec: &SpawnSpec,
    token: Option<&OwnedHandle>,
    job: &Job,
    opts: &super::ConfinementOptions,
) -> Result<(Child, bool), Start> {
    let conf = Start::Confinement;
    let (child_in, parent_in) = pipe().map_err(conf)?;
    let (parent_out, child_out) = pipe().map_err(conf)?;
    let (parent_err, child_err) = pipe().map_err(conf)?;
    let inherit = [
        child_in.as_raw_handle() as HANDLE,
        child_out.as_raw_handle() as HANDLE,
        child_err.as_raw_handle() as HANDLE,
    ];
    let program = wide_nul(spec.program.as_os_str());
    let line = winpolicy::command_line(&spec.program, &spec.args);
    let env = env_block(&spec.env);
    let cwd = wide_nul(spec.cwd.as_os_str());
    let mitigation = mitigations(opts);
    let child_policy = CHILD_PROCESS_RESTRICTED;
    let mut extras = token.is_some();
    let pi = loop {
        let mut attrs = Attributes::new(3).map_err(conf)?;
        if !attrs.set(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            &inherit,
            size_of::<[HANDLE; 3]>(),
        ) {
            return Err(conf(fail("limiting the inherited handles")));
        }
        if extras {
            if !attrs.set(
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                &mitigation,
                size_of::<u64>(),
            ) {
                tracing::warn!(
                    "process mitigations unavailable: {}",
                    io::Error::last_os_error()
                );
            }
            if !opts.allow_child_processes
                && !attrs.set(
                    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                    &child_policy,
                    size_of::<u32>(),
                )
            {
                tracing::warn!(
                    "child-process policy unavailable: {}",
                    io::Error::last_os_error()
                );
            }
        }
        // SAFETY: plain data; the fields used are set below.
        let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = inherit[0];
        si.StartupInfo.hStdOutput = inherit[1];
        si.StartupInfo.hStdError = inherit[2];
        si.lpAttributeList = attrs.list();
        let mut line_w: Vec<u16> = wide_nul(OsStr::new(&line));
        let flags = EXTENDED_STARTUPINFO_PRESENT
            | CREATE_SUSPENDED
            | CREATE_UNICODE_ENVIRONMENT
            | DETACHED_PROCESS;
        // SAFETY: the three handles are ours; inheritance is switched on only around the call
        // and the handle list keeps every other inheritable handle of this process out.
        unsafe {
            for h in inherit {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            }
        }
        // SAFETY: every pointer refers to a NUL-terminated buffer or structure alive for the
        // call; `pi` receives two handles owned below.
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            match token {
                Some(t) => CreateProcessAsUserW(
                    t.as_raw_handle(),
                    program.as_ptr(),
                    line_w.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    flags,
                    env.as_ptr().cast(),
                    cwd.as_ptr(),
                    std::ptr::addr_of!(si.StartupInfo),
                    &mut pi,
                ),
                None => CreateProcessW(
                    program.as_ptr(),
                    line_w.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    flags,
                    env.as_ptr().cast(),
                    cwd.as_ptr(),
                    std::ptr::addr_of!(si.StartupInfo),
                    &mut pi,
                ),
            }
        };
        let err = io::Error::last_os_error();
        // SAFETY: as above.
        unsafe {
            for h in inherit {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
        if ok != 0 {
            break pi;
        }
        let code = err.raw_os_error().map(|c| c as u32);
        if matches!(code, Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)) {
            return Err(Start::Spawn(err));
        }
        if extras && matches!(code, Some(ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)) {
            tracing::warn!("starting without process mitigations: {err}");
            extras = false;
            continue;
        }
        return Err(conf(Failure {
            step: if token.is_some() {
                "starting the process with the restricted token"
            } else {
                "starting the process"
            },
            err,
        }));
    };
    // SAFETY: CreateProcess returned two fresh handles we now own.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(pi.hProcess),
            OwnedHandle::from_raw_handle(pi.hThread),
        )
    };
    // SAFETY: both handles are live; a child that cannot join the job is killed before it ran.
    unsafe {
        if AssignProcessToJobObject(job.handle.as_raw_handle(), process.as_raw_handle()) == 0 {
            let f = fail("putting the process in its job");
            TerminateProcess(process.as_raw_handle(), 1);
            return Err(conf(f));
        }
        if ResumeThread(thread.as_raw_handle()) == u32::MAX {
            let f = fail("resuming the process");
            TerminateProcess(process.as_raw_handle(), 1);
            return Err(conf(f));
        }
    }
    drop((child_in, child_out, child_err, thread));
    Ok((
        Child {
            pid: pi.dwProcessId,
            process,
            stdin: parent_in,
            stdout: parent_out,
            stderr: parent_err,
        },
        token.is_some(),
    ))
}

/// Waits for the process to end and reads its exit code (an NTSTATUS such as 0xC0000005 shows
/// as a negative code).
fn wait_exit(process: &OwnedHandle) -> ExitInfo {
    let mut code = 0u32;
    // SAFETY: `process` is a live process handle with SYNCHRONIZE and query rights.
    let ok = unsafe {
        WaitForSingleObject(process.as_raw_handle(), INFINITE);
        GetExitCodeProcess(process.as_raw_handle(), &mut code)
    };
    ExitInfo {
        code: (ok != 0).then_some(code as i32),
        signal: None,
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod tests;

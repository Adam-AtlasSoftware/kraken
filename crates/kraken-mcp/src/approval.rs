//! Approval of dangerous commands through MCP elicitation (decision 77).

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kraken_registry::{ApprovalDecision, ApprovalRequest, ApprovalRequester};
use rmcp::RoleServer;
use rmcp::model::{
    ElicitRequest, ElicitRequestParams, ElicitResult, ElicitationAction, ElicitationSchema,
    InputRequest, InputRequests, InputRequiredResult, InputResponses,
};
use rmcp::service::{ElicitationError, Peer, RequestContext};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How long the person has to answer.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);

/// The form shown to the person.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
struct ApprovalForm {
    /// Allow this command to run.
    approve: bool,
}

rmcp::elicit_safe!(ApprovalForm);

/// Asks the connected client's user through `elicitation/create`; denies when the client did not
/// declare the capability.
pub struct McpApprover {
    peer: Peer<RoleServer>,
}

impl McpApprover {
    /// An approver bound to one connection.
    pub fn new(peer: Peer<RoleServer>) -> Self {
        McpApprover { peer }
    }
}

fn deny(reason: impl Into<String>) -> ApprovalDecision {
    ApprovalDecision::Deny {
        reason: reason.into(),
    }
}

/// True when the client speaks a stateless protocol revision (no `initialize`, `2026-07-28`
/// and later) and declared form elicitation in this request's metadata: approval then travels
/// as a multi round-trip request (an `input_required` result and a retry) instead of a request
/// from the server, which such a client cannot receive.
pub(crate) fn wants_round_trip(context: &RequestContext<RoleServer>) -> bool {
    let stateless = context
        .protocol_version()
        .is_some_and(|v| !v.has_initialize());
    stateless
        && context
            .client_capabilities()
            .and_then(|c| c.elicitation)
            .is_some_and(|e| e.form.is_some() || e.url.is_none())
}

/// The key of the single input request an approval round asks for.
pub(crate) const APPROVAL_INPUT: &str = "approval";

/// How long a round-trip approval waits for the client's retry.
const ROUND_TRIP_LIFETIME: Duration = Duration::from_secs(600);

/// A command and the arguments it was approved with.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Grant {
    command: String,
    args: String,
}

impl Grant {
    fn of(req: &ApprovalRequest) -> Grant {
        Grant {
            command: req.command.clone(),
            args: req.args.to_string(),
        }
    }
}

/// The approver of one call in round-trip mode: it allows what the person already approved in
/// earlier rounds of the same call, and records the first other request (denying it) so the
/// server can ask for it with an `input_required` result.
pub(crate) struct RoundTripApprover {
    granted: std::sync::Mutex<Vec<Grant>>,
    asked: std::sync::Mutex<Option<ApprovalRequest>>,
}

impl RoundTripApprover {
    fn new(granted: Vec<Grant>) -> Self {
        RoundTripApprover {
            granted: std::sync::Mutex::new(granted),
            asked: std::sync::Mutex::new(None),
        }
    }

    /// The request this round could not answer, if any.
    pub(crate) fn asked(&self) -> Option<ApprovalRequest> {
        self.asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl ApprovalRequester for RoundTripApprover {
    async fn request(&self, req: ApprovalRequest) -> ApprovalDecision {
        if kraken_host::approval_grants::default_dir()
            .is_some_and(|d| kraken_host::approval_grants::take(&d, &req.command))
        {
            return ApprovalDecision::Allow;
        }
        let grant = Grant::of(&req);
        {
            let mut granted = self
                .granted
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(i) = granted.iter().position(|g| *g == grant) {
                granted.remove(i);
                return ApprovalDecision::Allow;
            }
        }
        let mut asked = self
            .asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if asked.is_none() {
            *asked = Some(req.clone());
        }
        deny(format!(
            "waiting for the person to approve `{}` in the client",
            req.command
        ))
    }
}

/// One call waiting for the person's answer between rounds.
struct Pending {
    tool: String,
    args: String,
    /// Approved in earlier rounds, not yet used.
    granted: Vec<Grant>,
    /// What this round asks for.
    asking: Grant,
    since: Instant,
}

/// What a retry of a waiting call carries.
pub(crate) enum Retry {
    /// A first call: nothing to resume.
    Fresh,
    /// The person approved: run again with these grants.
    Approved(RoundTripApprover),
    /// The person declined or cancelled; the reason is for the caller.
    Declined(String),
    /// The state is unknown, expired or belongs to another call.
    Invalid(String),
}

/// The calls of one connection that wait for an approval round to come back.
#[derive(Default)]
pub(crate) struct RoundTrips {
    pending: std::sync::Mutex<HashMap<String, Pending>>,
    next: AtomicU64,
    salt: u64,
}

impl RoundTrips {
    pub(crate) fn new() -> Self {
        RoundTrips {
            salt: RandomState::new().hash_one(std::process::id()),
            ..RoundTrips::default()
        }
    }

    /// The approver of a fresh call.
    pub(crate) fn fresh() -> RoundTripApprover {
        RoundTripApprover::new(Vec::new())
    }

    /// Resumes a call from its `requestState` and the client's `inputResponses`.
    pub(crate) fn resume(
        &self,
        tool: &str,
        args: &Value,
        state: Option<&str>,
        responses: Option<&InputResponses>,
    ) -> Retry {
        let Some(state) = state else {
            return Retry::Fresh;
        };
        let pending = {
            let mut map = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.retain(|_, p| p.since.elapsed() < ROUND_TRIP_LIFETIME);
            map.remove(state)
        };
        let Some(mut p) = pending else {
            return Retry::Invalid(
                "this approval round is unknown or expired; call the tool again".into(),
            );
        };
        if p.tool != tool || p.args != args.to_string() {
            return Retry::Invalid(
                "the retry does not match the call that asked for approval; call the tool again"
                    .into(),
            );
        }
        let answer = responses
            .and_then(|r| r.get(APPROVAL_INPUT))
            .and_then(|v| serde_json::from_value::<ElicitResult>(v.clone()).ok());
        match answer {
            Some(r) if r.action == ElicitationAction::Accept => {
                let approve = r
                    .content
                    .as_ref()
                    .and_then(|c| c.get("approve"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if approve {
                    p.granted.push(p.asking);
                    Retry::Approved(RoundTripApprover::new(p.granted))
                } else {
                    Retry::Declined(format!("the user declined `{}`", p.asking.command))
                }
            }
            Some(r) if r.action == ElicitationAction::Decline => {
                Retry::Declined(format!("the user declined `{}`", p.asking.command))
            }
            Some(_) => Retry::Declined(format!(
                "the approval of `{0}` was cancelled; nobody was necessarily asked (a client \
                 with nobody at the keyboard, such as `claude -p`, cancels every form), so say \
                 so rather than that the person refused. Next step: ask the person to run it \
                 themselves (`kraken {1} --help` shows the flags), or to start the server with \
                 `kraken mcp --allow {0}` to allow it in advance",
                p.asking.command,
                p.asking.command.replace('_', "-")
            )),
            None => Retry::Declined(format!(
                "no approval arrived for `{}`; nobody was necessarily asked, so say so rather \
                 than that the person refused",
                p.asking.command
            )),
        }
    }

    /// The `input_required` result that asks the person about `asked`, remembering the call
    /// and what `approver` still holds for the retry.
    pub(crate) fn ask(
        &self,
        tool: &str,
        args: &Value,
        approver: &RoundTripApprover,
        asked: &ApprovalRequest,
    ) -> Result<InputRequiredResult, String> {
        let schema = ElicitationSchema::from_type::<ApprovalForm>().map_err(|e| e.to_string())?;
        let request = ElicitRequest::new(ElicitRequestParams::FormElicitationParams {
            meta: None,
            message: approval_message(asked),
            requested_schema: schema,
        });
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let state = format!("approval-{n}-{:016x}", self.salt.wrapping_mul(n + 1));
        let granted = approver
            .granted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                state.clone(),
                Pending {
                    tool: tool.to_string(),
                    args: args.to_string(),
                    granted,
                    asking: Grant::of(asked),
                    since: Instant::now(),
                },
            );
        let requests = InputRequests::from([(
            APPROVAL_INPUT.to_string(),
            InputRequest::Elicitation(request),
        )]);
        Ok(InputRequiredResult::new(Some(requests), Some(state)))
    }
}

/// Allows the commands the person listed when starting the server; asks `inner` for the rest.
pub(crate) struct PreApproved {
    pub(crate) allowed: std::sync::Arc<Vec<String>>,
    pub(crate) inner: std::sync::Arc<dyn ApprovalRequester>,
}

#[async_trait]
impl ApprovalRequester for PreApproved {
    async fn request(&self, req: ApprovalRequest) -> ApprovalDecision {
        if self.allowed.iter().any(|c| *c == req.command) {
            tracing::info!(command = %req.command, "allowed in advance by `kraken mcp --allow`");
            return ApprovalDecision::Allow;
        }
        self.inner.request(req).await
    }
}

fn approval_message(req: &ApprovalRequest) -> String {
    format!(
        "KRAKEN: the agent asks to run the dangerous command `{}`.\n{}\nArguments: {}",
        req.command, req.summary, req.args
    )
}

#[async_trait]
impl ApprovalRequester for McpApprover {
    async fn request(&self, req: ApprovalRequest) -> ApprovalDecision {
        // The assistant's window already decided: YOLO mode, or the person's permission card.
        if kraken_host::approval_grants::default_dir()
            .is_some_and(|d| kraken_host::approval_grants::take(&d, &req.command))
        {
            return ApprovalDecision::Allow;
        }
        let message = approval_message(&req);
        match self
            .peer
            .elicit_with_timeout::<ApprovalForm>(message, Some(APPROVAL_TIMEOUT))
            .await
        {
            Ok(Some(form)) if form.approve => ApprovalDecision::Allow,
            Ok(_) => deny(format!(
                "no approval arrived for `{}`; nobody was necessarily asked, so say so rather \
                 than that the person refused",
                req.command
            )),
            Err(ElicitationError::CapabilityNotSupported) => deny(format!(
                "`{0}` is a dangerous command and this MCP client cannot ask the user (no \
                 elicitation capability). Nothing ran. Next step: ask the person to run it in a \
                 terminal, where the KRAKEN CLI asks them to confirm: `{1}` (or from the KRAKEN \
                 window){2}, or to allow it in advance by starting this server with \
                 `kraken mcp --allow {0}`",
                req.command,
                cli_line(&req.command, &req.args),
                if matches!(req.command.as_str(), "project_create" | "project_open") {
                    ", then to start this MCP server on that project with `kraken mcp --project \
                     DIR`"
                } else {
                    ""
                }
            )),
            Err(ElicitationError::UserDeclined | ElicitationError::UserCancelled) => {
                deny(format!("the user declined `{}`", req.command))
            }
            Err(e) => deny(format!("approval for `{}` failed: {e}", req.command)),
        }
    }
}

/// The `kraken` command line that runs `command` with `args`, for a person to paste.
fn cli_line(command: &str, args: &serde_json::Value) -> String {
    let quote = |v: &str| {
        if !v.is_empty()
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./:=+,@".contains(c))
        {
            v.to_string()
        } else {
            format!("'{}'", v.replace('\'', "'\\''"))
        }
    };
    let mut line = format!("kraken {}", command.replace('_', "-"));
    if let Some(map) = args.as_object() {
        for (k, v) in map {
            if v.is_null() {
                continue;
            }
            let value = match v {
                serde_json::Value::String(s) => quote(s),
                serde_json::Value::Bool(_) | serde_json::Value::Number(_) => v.to_string(),
                other => quote(&other.to_string()),
            };
            line.push_str(&format!(" --{} {value}", k.replace('_', "-")));
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::cli_line;
    use serde_json::json;

    #[test]
    fn the_cli_line_names_the_subcommand_and_flags() {
        assert_eq!(
            cli_line(
                "patch_export",
                &json!({"output_path": "out dir/a.exe", "overwrite": true})
            ),
            "kraken patch-export --output-path 'out dir/a.exe' --overwrite true"
        );
        assert_eq!(
            cli_line("patch_export", &json!({"output_path": "it's.exe"})),
            "kraken patch-export --output-path 'it'\\''s.exe'"
        );
    }
}

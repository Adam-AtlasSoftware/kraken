//! Approval of dangerous commands through MCP elicitation (decision 77).

use std::time::Duration;

use async_trait::async_trait;
use kraken_registry::{ApprovalDecision, ApprovalRequest, ApprovalRequester};
use rmcp::RoleServer;
use rmcp::service::{ElicitationError, Peer};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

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

#[async_trait]
impl ApprovalRequester for McpApprover {
    async fn request(&self, req: ApprovalRequest) -> ApprovalDecision {
        // The assistant's window already decided: YOLO mode, or the person's permission card.
        if kraken_host::approval_grants::default_dir()
            .is_some_and(|d| kraken_host::approval_grants::take(&d, &req.command))
        {
            return ApprovalDecision::Allow;
        }
        let message = format!(
            "KRAKEN: the agent asks to run the dangerous command `{}`.\n{}\nArguments: {}",
            req.command, req.summary, req.args
        );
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
                "`{}` is a dangerous command and this MCP client cannot ask the user (no \
                 elicitation capability). Nothing ran. Ask the person to run it in a terminal, \
                 where the KRAKEN CLI asks them to confirm: `{}` (or from the KRAKEN window)",
                req.command,
                cli_line(&req.command, &req.args)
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

//! Registry entries as MCP tool definitions.

use kraken_registry::{Entry, Permission, Registry};
use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use serde_json::Value;

fn object_schema(v: &Value) -> Option<JsonObject> {
    match v {
        Value::Object(m) if m.get("type").and_then(Value::as_str) == Some("object") => {
            let mut v = Value::Object(m.clone());
            strip_unknown_formats(&mut v);
            match v {
                Value::Object(m) => Some(m),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The `format` values JSON Schema defines. schemars adds Rust-only ones (`uint64`, `int32`,
/// `double`, ...) that clients' validators do not know: Claude Code prints a warning for each
/// on every start, so they are dropped (unsigned integers keep `minimum: 0`).
const STANDARD_FORMATS: [&str; 19] = [
    "date-time",
    "date",
    "time",
    "duration",
    "email",
    "idn-email",
    "hostname",
    "idn-hostname",
    "ipv4",
    "ipv6",
    "uri",
    "uri-reference",
    "iri",
    "iri-reference",
    "uuid",
    "uri-template",
    "json-pointer",
    "relative-json-pointer",
    "regex",
];

fn strip_unknown_formats(v: &mut Value) {
    match v {
        Value::Object(m) => {
            let unknown = m
                .get("format")
                .and_then(Value::as_str)
                .filter(|f| !STANDARD_FORMATS.contains(f))
                .map(str::to_string);
            if let Some(f) = unknown {
                m.remove("format");
                if f.starts_with("uint") && !m.contains_key("minimum") {
                    m.insert("minimum".into(), Value::from(0));
                }
            }
            for (k, child) in m.iter_mut() {
                // Property names are data, not keywords: a property called `format` stays.
                if k == "properties" || k == "$defs" || k == "definitions" {
                    if let Value::Object(props) = child {
                        props.values_mut().for_each(strip_unknown_formats);
                    }
                } else {
                    strip_unknown_formats(child);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(strip_unknown_formats),
        _ => {}
    }
}

/// The tool definition of one command.
pub fn tool_for(entry: &Entry) -> Tool {
    let spec = entry.spec();
    let description = spec.tool_description();
    let input = object_schema(entry.args_schema()).unwrap_or_else(|| {
        let mut m = JsonObject::new();
        m.insert("type".into(), Value::String("object".into()));
        m
    });
    let annotations = match spec.permission {
        Permission::Safe => ToolAnnotations::new().read_only(true),
        Permission::Mutating => ToolAnnotations::new().read_only(false).destructive(false),
        Permission::Dangerous => ToolAnnotations::new().read_only(false).destructive(true),
    }
    .open_world(false);
    let mut tool = Tool::new(spec.name.clone(), description, input).annotate(annotations);
    if let Some(out) = object_schema(entry.output_schema()) {
        tool = tool.with_raw_output_schema(out.into());
    }
    tool
}

/// Tool definitions for every command, sorted by name.
pub fn tools_for(registry: &Registry) -> Vec<Tool> {
    registry.iter().map(tool_for).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_standard_command_becomes_a_tool_with_schemas() {
        let r = Registry::standard();
        let tools = tools_for(&r);
        assert_eq!(tools.len(), r.len());
        for t in &tools {
            assert_eq!(
                t.input_schema.get("type").and_then(Value::as_str),
                Some("object"),
                "{}",
                t.name
            );
            assert!(t.output_schema.is_some(), "{} has an output schema", t.name);
            assert!(t.description.as_deref().is_some_and(|d| !d.is_empty()));
        }
    }

    #[test]
    fn schemas_carry_only_standard_formats() {
        fn formats(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::Object(m) => {
                    if let Some(f) = m.get("format").and_then(Value::as_str) {
                        out.push(f.to_string());
                    }
                    m.values().for_each(|c| formats(c, out));
                }
                Value::Array(a) => a.iter().for_each(|c| formats(c, out)),
                _ => {}
            }
        }
        let r = Registry::standard();
        let mut seen = Vec::new();
        for t in tools_for(&r) {
            formats(&Value::Object((*t.input_schema).clone()), &mut seen);
            if let Some(o) = &t.output_schema {
                formats(&Value::Object((**o).clone()), &mut seen);
            }
        }
        let odd: Vec<_> = seen
            .iter()
            .filter(|f| !STANDARD_FORMATS.contains(&f.as_str()))
            .collect();
        assert!(odd.is_empty(), "non-standard formats: {odd:?}");

        let mut v = serde_json::json!({
            "type": "object",
            "properties": {
                "size": {"type": "integer", "format": "uint64"},
                "format": {"type": "string"},
                "when": {"type": "string", "format": "date-time"}
            }
        });
        strip_unknown_formats(&mut v);
        assert_eq!(
            v["properties"]["size"],
            serde_json::json!({"type": "integer", "minimum": 0})
        );
        assert_eq!(
            v["properties"]["format"],
            serde_json::json!({"type": "string"})
        );
        assert_eq!(v["properties"]["when"]["format"], "date-time");
    }

    #[test]
    fn annotations_follow_the_permission() {
        let r = Registry::standard();
        let list = tool_for(r.get("list_functions").expect("list_functions"));
        assert_eq!(list.annotations.and_then(|a| a.read_only_hint), Some(true));
        let rename = tool_for(r.get("rename_symbol").expect("rename_symbol"));
        let a = rename.annotations.expect("annotations");
        assert_eq!(a.read_only_hint, Some(false));
        assert_eq!(a.destructive_hint, Some(false));
    }
}

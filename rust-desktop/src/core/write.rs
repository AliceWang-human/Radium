use serde_json::Value;
use std::sync::LazyLock;

static CATALOG: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../../../core-daemon/internal/rpc/write_contract.json"
    ))
    .expect("invalid desktop write contract")
});

fn field(kind: &str, v: &Value) -> bool {
    match kind {
        "snapshot" => {
            v["settings"].is_object()
                && field("uint", &v["configRevision"])
                && field("uint", &v["snapshotRevision"])
                && v["snapshotRevision"] == v["status"]["statusRevision"]
        }
        "uint" => v.as_u64().is_some_and(|n| n < 1 << 53),
        "strings" => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
        "object" => v.is_object(),
        "bool" => v.is_boolean(),
        "true" | "false" => v.as_bool() == Some(kind == "true"),
        "string" => v.is_string(),
        "text" => v.as_str().is_some_and(|s| !s.trim().is_empty()),
        alternatives => alternatives.split('|').any(|s| v == s),
    }
}

fn matches(shape: &Value, v: &Value) -> bool {
    v.is_object()
        && shape.as_object().unwrap().iter().all(|(key, kind)| {
            let kind = kind.as_str().unwrap();
            if key == "$" {
                return field(kind, v);
            }
            v.get(key.trim_end_matches('?'))
                .map_or(key.ends_with('?'), |item| field(kind, item))
        })
}

pub fn request(method: &str, v: &Value) -> bool {
    CATALOG.get(method).is_none_or(|s| matches(&s["params"], v))
}
pub fn result(method: &str, v: &Value) -> bool {
    CATALOG.get(method).is_none_or(|s| {
        s["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|shape| matches(shape, v))
    })
}

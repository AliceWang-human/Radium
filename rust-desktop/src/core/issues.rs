use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashMap, sync::LazyLock};

#[derive(Deserialize)]
struct Specification {
    certainty: String,
    retryable: bool,
    arguments: String,
}

static CATALOG: LazyLock<HashMap<String, Specification>> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../../../core-daemon/internal/rpc/public_errors.json"
    ))
    .expect("invalid bundled public error catalog")
});

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Issue {
    code: String,
    certainty: String,
    retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    controller: Option<String>,
}

impl Issue {
    fn validate(self) -> Option<Self> {
        let spec = CATALOG.get(&self.code)?;
        let has_port = matches!(spec.arguments.as_str(), "port" | "controllerPort");
        let has_controller = matches!(spec.arguments.as_str(), "controller" | "controllerPort");
        if spec.certainty != self.certainty
            || spec.retryable != self.retryable
            || self.port.is_some() != has_port
            || self.port == Some(0)
            || self.controller.is_some() != has_controller
            || self
                .controller
                .as_deref()
                .is_some_and(|kind| !matches!(kind, "clash" | "native"))
        {
            return None;
        }
        Some(self)
    }
    fn legacy(self) -> String {
        let mut msg = self.code;
        if let Some(kind) = self.controller {
            msg.push(':');
            msg.push_str(&kind);
        }
        if let Some(port) = self.port {
            msg.push(':');
            msg.push_str(&port.to_string());
        }
        if msg.starts_with("controller_host_unavailable:") {
            msg.push_str(":unavailable");
        }
        msg
    }
}

// Local lifecycle errors remain strings. Go errors travel as allow-listed
// records so that desktop callers can select the exact affected control.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum CommandFailure {
    Detail(Issue),
    Text(String),
}
pub type DetailedReply = Result<Value, CommandFailure>;

impl CommandFailure {
    pub(super) fn read(error: &Value) -> Self {
        if let Some(data) = error.get("data") {
            return serde_json::from_value::<Issue>(data.clone())
                .ok()
                .and_then(Issue::validate)
                .map(Self::Detail)
                .unwrap_or_else(|| Self::Text("operation_failed".into()));
        }
        Self::Text(safe_error(error["message"].as_str().unwrap_or("")))
    }

    pub(super) fn legacy(self) -> String {
        match self {
            Self::Detail(d) => d.legacy(),
            Self::Text(s) => s,
        }
    }
}

impl From<String> for CommandFailure {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}
impl From<&str> for CommandFailure {
    fn from(text: &str) -> Self {
        Self::Text(text.into())
    }
}

// Compatibility only for older cores without error.data.
pub(super) fn safe_error(message: &str) -> String {
    let mut parts = message.split(':');
    let code = match parts.next().unwrap_or("") {
        "group changed; reopen the editor" | "group no longer exists" => "group_changed",
        "this node cannot be exported as a portable share link" => "profile_not_portable",
        other => other,
    };
    let fallback = || "operation_failed".to_owned();
    let Some(spec) = CATALOG.get(code) else {
        return fallback();
    };
    let controller = if matches!(spec.arguments.as_str(), "controller" | "controllerPort") {
        parts.next().map(str::to_owned)
    } else {
        None
    };
    let port = if matches!(spec.arguments.as_str(), "port" | "controllerPort") {
        parts.next().and_then(|p| p.parse::<u16>().ok())
    } else {
        None
    };
    Issue {
        code: code.to_owned(),
        certainty: spec.certainty.clone(),
        retryable: spec.retryable,
        controller,
        port,
    }
    .validate()
    .map(Issue::legacy)
    .unwrap_or_else(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shared_contract_and_invalid_records() {
        let cases: Vec<Value> = serde_json::from_str(include_str!(
            "../../../core-daemon/internal/rpc/testdata/public_errors.json"
        ))
        .unwrap();
        for row in cases {
            let frame = json!({"data":row["data"],"message":"private credentials"});
            let detail = CommandFailure::read(&frame);
            assert_eq!(serde_json::to_value(&detail).unwrap(), row["data"]);
            assert_eq!(detail.legacy(), row["legacy"].as_str().unwrap());
            assert_eq!(
                safe_error(row["legacy"].as_str().unwrap()),
                row["legacy"].as_str().unwrap()
            );
        }
        for patch in [
            json!({"port":0}),
            json!({"port":65536}),
            json!({"controller":"unknown"}),
            json!({"retryable":true}),
            json!({"certainty":"unknown"}),
            json!({"url":"private"}),
            json!({"code":"mac_private_endpoint"}),
        ] {
            let mut data = json!({"code":"controller_port_busy","port":9091,"controller":"native","retryable":false,"certainty":"unapplied"});
            data.as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            let error = CommandFailure::read(&json!({"data":data,"message":"private"}));
            assert_eq!(error.legacy(), "operation_failed");
        }
    }
}

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Issue {
    pub path: Vec<Value>,
    pub message: String,
    pub code: String,
}

impl Issue {
    pub fn new(path: &[Value], code: &str, message: impl Into<String>) -> Self {
        Self {
            path: path.to_vec(),
            code: code.into(),
            message: message.into(),
        }
    }
    pub fn display_path(&self) -> String {
        if self.path.is_empty() {
            return "(root)".into();
        }
        self.path
            .iter()
            .map(|p| {
                p.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| p.to_string())
            })
            .collect::<Vec<_>>()
            .join(".")
    }
}

pub(crate) fn child(path: &[Value], key: impl Into<Value>) -> Vec<Value> {
    let mut out = path.to_vec();
    out.push(key.into());
    out
}

pub fn enabled(value: Option<&str>) -> bool {
    value.is_some_and(|s| !s.is_empty())
}
pub fn format(message: &str) -> String {
    format!("[SandboxDebug] {message}")
}

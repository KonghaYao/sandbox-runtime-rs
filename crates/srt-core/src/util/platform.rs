pub fn platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macos",
        "linux" => "linux",
        "windows" => "windows",
        _ => "unknown",
    }
}
pub fn wsl_version(proc_version: &str) -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let lower = proc_version.to_lowercase();
    if let Some(at) = lower.find("wsl") {
        let digits = lower[at + 3..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>();
        if !digits.is_empty() {
            return Some(digits);
        }
    }
    lower.contains("microsoft").then(|| "1".into())
}

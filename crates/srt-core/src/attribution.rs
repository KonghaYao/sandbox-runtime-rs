pub fn sanitize_violation_text(text: &str) -> String {
    let mut out = String::new();
    let mut unsafe_run = false;
    for c in text.chars() {
        let unsafe_char = matches!(c,'\u{0}'..='\u{1f}'|'\u{7f}'..='\u{9f}'|'\u{ad}'|'\u{61c}'|'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{2064}'|'\u{2066}'..='\u{2069}'|'\u{feff}'|'\u{e0000}'..='\u{e007f}');
        if unsafe_char {
            if !unsafe_run {
                out.push(' ');
            }
            unsafe_run = true;
        } else {
            unsafe_run = false;
            if !matches!(c, '<' | '>') {
                out.push(c);
            }
        }
    }
    out.trim().into()
}
pub fn cut_utf16(text: &str, max: usize) -> String {
    String::from_utf16_lossy(&text.encode_utf16().take(max).collect::<Vec<_>>())
}
pub fn sanitize_denial_reason(text: &str) -> String {
    cut_utf16(&sanitize_violation_text(text), 500)
        .trim_end()
        .into()
}
pub fn sanitize_unregistered_command_key(text: &str) -> String {
    cut_utf16(&sanitize_violation_text(text), 100)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sanitizing_vectors() {
        assert_eq!(
            sanitize_violation_text(" <deny>\n\r\u{202e}path\0 "),
            "deny path"
        );
        assert_eq!(cut_utf16("a💩b", 2), "a\u{fffd}");
        assert_eq!(cut_utf16("💩", 0), "");
        assert_eq!(cut_utf16("💩", 1), "\u{fffd}");
        assert_eq!(cut_utf16("a💩b", 3), "a💩");
        assert_eq!(sanitize_denial_reason(&"a".repeat(501)).len(), 500);
    }
}

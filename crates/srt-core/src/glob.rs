use regress::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Text(String),
    Separator,
    AnyChar,
    Star,
    Globstar,
    GlobstarSlash,
    Set {
        members: String,
        matches_separator: bool,
    },
}
fn set_ranges(members: &str) -> Option<Vec<(u16, u16)>> {
    let s = members.encode_utf16().collect::<Vec<_>>();
    if s.is_empty() {
        return None;
    }
    let mut ranges = vec![];
    let mut i = 0;
    while i < s.len() {
        let from = s[i];
        let to = if s.get(i + 1) == Some(&(b'-' as u16)) && i + 2 < s.len() {
            i += 2;
            s[i]
        } else {
            from
        };
        if to < from {
            return None;
        }
        ranges.push((from, to));
        i += 1;
    }
    Some(ranges)
}
fn wildcard(tokens: &mut Vec<Token>, kind: Token) {
    if tokens.last() == Some(&Token::Globstar) || tokens.last() == Some(&kind) {
        return;
    }
    let merge = kind == Token::Globstar
        || (tokens.len() >= 2
            && tokens[tokens.len() - 2] == kind
            && matches!(tokens.last(), Some(Token::Star | Token::GlobstarSlash)));
    if merge {
        while matches!(tokens.last(), Some(Token::Star | Token::GlobstarSlash)) {
            tokens.pop();
        }
        tokens.push(Token::Globstar);
    } else {
        tokens.push(kind);
    }
}
pub fn parse(pattern: &str) -> Vec<Token> {
    let mut tokens = vec![];
    let mut text = String::new();
    let mut i = 0;
    let mut brackets_text_until = 0;
    let flush = |tokens: &mut Vec<Token>, text: &mut String| {
        if !text.is_empty() {
            tokens.push(Token::Text(std::mem::take(text)));
        }
    };
    while i < pattern.len() {
        let c = pattern[i..].chars().next().unwrap();
        match c {
            '/' | '?' => {
                flush(&mut tokens, &mut text);
                tokens.push(if c == '/' {
                    Token::Separator
                } else {
                    Token::AnyChar
                });
                i += 1;
            }
            '*' => {
                flush(&mut tokens, &mut text);
                let start = i;
                while pattern.as_bytes().get(i) == Some(&b'*') {
                    i += 1;
                }
                let with_slash = i - start >= 2 && pattern.as_bytes().get(i) == Some(&b'/');
                let rest = i - start - if with_slash { 2 } else { 0 };
                if rest >= 2 {
                    wildcard(&mut tokens, Token::Globstar);
                }
                if rest == 1 {
                    wildcard(&mut tokens, Token::Star);
                }
                if with_slash {
                    wildcard(&mut tokens, Token::GlobstarSlash);
                    i += 1;
                }
            }
            '[' if i >= brackets_text_until => {
                if let Some(close) = pattern[i + 1..].find(']').map(|p| p + i + 1) {
                    let members = &pattern[i + 1..close];
                    if let Some(ranges) = set_ranges(members) {
                        flush(&mut tokens, &mut text);
                        tokens.push(Token::Set {
                            members: members.into(),
                            matches_separator: ranges.iter().any(|(a, b)| *a <= 47 && 47 <= *b),
                        });
                        i = close + 1;
                        continue;
                    }
                    brackets_text_until = close + 1;
                } else {
                    brackets_text_until = pattern.len();
                }
                text.push(c);
                i += 1;
            }
            _ => {
                text.push(c);
                i += c.len_utf8();
            }
        }
    }
    flush(&mut tokens, &mut text);
    tokens
}
pub fn escape_regex(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if ".*+?^${}()|[]\\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}
pub fn token_regex(token: &Token) -> String {
    match token {
        Token::Text(s) => escape_regex(s),
        Token::Separator => "/".into(),
        Token::AnyChar => "[^/]".into(),
        Token::Star => "[^/]*".into(),
        Token::Globstar => ".*".into(),
        Token::GlobstarSlash => "(.*/)?".into(),
        Token::Set { members, .. } => {
            let mut out = String::from("[");
            for c in members.chars() {
                if ".^$+{}()|\\".contains(c) {
                    out.push('\\');
                }
                out.push(c);
            }
            out.push(']');
            out
        }
    }
}
pub fn to_regex(s: &str) -> String {
    format!("^{}$", parse(s).iter().map(token_regex).collect::<String>())
}
pub fn deny_regex(s: &str) -> String {
    let mut r = to_regex(s);
    r.pop();
    r.push_str("(/.*)?$");
    r
}
pub fn matches(pattern: &str, name: &str) -> Result<bool, regress::Error> {
    let pattern = to_regex(pattern);
    let regex = Regex::from_unicode(
        pattern.encode_utf16().map(u32::from),
        regress::Flags::default(),
    )?;
    let text = name.encode_utf16().collect::<Vec<_>>();
    Ok(regex.find_from_ucs2(&text, 0).next().is_some())
}
pub fn contains_glob(s: &str) -> bool {
    s.contains(['*', '?', '[', ']'])
}
pub fn contains_glob_for_platform(s: &str) -> bool {
    if cfg!(windows) {
        s.contains(['*', '?'])
    } else {
        contains_glob(s)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn syntax_vectors() {
        for (glob, name, yes) in [
            ("*.ts", "a.ts", true),
            ("*.ts", "a/b.ts", false),
            ("**/*.ts", "a.ts", true),
            ("**/*.ts", "a/b.ts", true),
            ("[user-id]", "[user-id]", true),
            ("[!a]", "!", true),
            ("[!a]", "b", false),
            ("[+-9]", "/", true),
            ("a?", "a💩", false),
            ("a\\*", "a\\x", true),
        ] {
            assert_eq!(matches(glob, name).unwrap(), yes, "{glob} {name}");
        }
        assert_eq!(to_regex("**/**/"), "^(.*/)?$");
        assert_eq!(to_regex("***/*"), "^.*$");
    }
}

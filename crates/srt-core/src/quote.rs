pub fn quote(args: &[impl AsRef<str>]) -> String {
    args.iter()
        .map(|arg| {
            let s = arg.as_ref();
            let safe = |c: char| c.is_ascii_alphanumeric() || "_./:@+,-".contains(c);
            if s.chars().next().is_some_and(safe) && s.chars().all(|c| safe(c) || c == '=') {
                s.to_owned()
            } else {
                format!("'{}'", s.replace('\'', "'\"'\"'"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shell_vectors() {
        for (args, expected) in [
            (vec!["echo", "hi"], "echo hi"),
            (vec!["", "a b"], "'' 'a b'"),
            (vec!["a'b!"], "'a'\"'\"'b!'"),
            (vec!["=ls", "A=x"], "'=ls' A=x"),
            (vec!["$(id)", "x\\y"], "'$(id)' 'x\\y'"),
        ] {
            assert_eq!(quote(&args), expected);
        }
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Options {
    pub debug: bool,
    pub settings: Option<String>,
    pub command: Option<String>,
    pub control_fd: Option<String>,
    pub operands: Vec<String>,
}
#[derive(Debug, PartialEq)]
pub enum Action {
    Version,
    Help,
    Proxy(Vec<String>),
    Windows(String, Vec<String>, bool),
    Run(Options),
}
fn missing(flag: &str) -> String {
    format!("error: option '{flag}' argument missing\n")
}
pub fn parse(args: &[String]) -> Result<Action, String> {
    let mut o = Options::default();
    let mut i = 0;
    let mut literal = false;
    let mut help = false;
    let mut subcommand = None;
    let mut root_help = false;
    // commander 在第一个未知选项后把其余参数交给 command；已知根选项仍继续解析。
    let mut unknown = false;
    while i < args.len() {
        let arg = &args[i];
        if literal {
            if unknown && matches!(arg.as_str(), "--help" | "-h") && subcommand.is_none() {
                root_help = true;
            }
            o.operands.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            literal = true;
            i += 1;
            continue;
        }
        if o.operands.is_empty()
            && !unknown
            && matches!(
                arg.as_str(),
                "proxy" | "windows-install" | "windows-uninstall"
            )
        {
            subcommand = Some(arg.clone());
            o.operands.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--version" || arg == "-V" || arg.starts_with("-V") && !arg.starts_with("--") {
            return Ok(Action::Version);
        }
        if arg == "--help" || arg == "-h" {
            help = true;
            root_help |= subcommand.is_none();
            if subcommand.as_deref() == Some("proxy") {
                o.operands.push(arg.clone());
            }
            i += 1;
            continue;
        }
        let (name, attached) = if arg.starts_with("--") {
            arg.split_once('=')
                .map_or((arg.as_str(), None), |(a, b)| (a, Some(b.to_owned())))
        } else if arg.starts_with('-')
            && !arg.starts_with("--")
            && arg.len() > 2
            && arg.as_bytes()[1].is_ascii()
        {
            (&arg[..2], Some(arg[2..].to_owned()))
        } else {
            (arg.as_str(), None)
        };
        if name == "-V" {
            return Ok(Action::Version);
        }
        if name == "-d" || name == "--debug" {
            if name.starts_with("--") && attached.is_some() {
                unknown = true;
                o.operands.push(arg.clone());
            } else {
                o.debug = true;
                if let Some(rest) = attached {
                    let mut expanded = args[..i].to_vec();
                    expanded.push("-d".into());
                    expanded.push(format!("-{rest}"));
                    expanded.extend_from_slice(&args[i + 1..]);
                    return parse(&expanded);
                }
            }
        } else if matches!(name, "-s" | "--settings" | "-c" | "--control-fd") {
            let flag = match name {
                "-s" | "--settings" => "-s, --settings <path>",
                "-c" => "-c <command>",
                _ => "--control-fd <fd>",
            };
            let value = match attached {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i).cloned().ok_or_else(|| missing(flag))?
                }
            };
            match name {
                "-s" | "--settings" => o.settings = Some(value),
                "-c" => o.command = Some(value),
                _ => {
                    let valid = !value.is_empty()
                        && value.bytes().all(|b| b.is_ascii_digit())
                        && value.parse::<f64>().is_ok_and(|n| n >= 3.);
                    if !valid {
                        return Err(format!(
                            "error: option '--control-fd <fd>' argument '{value}' is invalid. must be an integer file descriptor >= 3 (0-2 are stdin, stdout and stderr).\n"
                        ));
                    }
                    o.control_fd = Some(value);
                }
            }
        } else {
            if arg.starts_with('-') && arg != "-" {
                unknown = true;
            }
            o.operands.push(arg.clone());
        }
        i += 1;
    }
    if root_help {
        return Ok(Action::Help);
    }
    // `--` 只终止根选项扫描，不阻止第一个 operand 被分派成子命令。
    let command = subcommand.as_deref().or_else(|| {
        o.operands
            .first()
            .map(String::as_str)
            .filter(|s| matches!(*s, "proxy" | "windows-install" | "windows-uninstall"))
    });
    match command {
        Some("proxy") => {
            let mut args = o.operands[1..].to_vec();
            if o.debug {
                args.push("--debug".into());
            }
            Ok(Action::Proxy(args))
        }
        Some(name @ ("windows-install" | "windows-uninstall")) => Ok(Action::Windows(
            name.to_owned(),
            o.operands[1..].to_vec(),
            help,
        )),
        _ if help => Ok(Action::Help),
        _ => Ok(Action::Run(o)),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn p(args: &[&str]) -> Result<Action, String> {
        parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }
    #[test]
    fn operands() {
        assert!(
            matches!(p(&["echo","--unknown","-d","x"]),Ok(Action::Run(o)) if o.debug && o.operands == ["echo","--unknown","x"])
        );
        assert!(matches!(p(&["--","--version"]),Ok(Action::Run(o)) if o.operands == ["--version"]));
        assert!(
            matches!(p(&["-cecho hi"]),Ok(Action::Run(o)) if o.command.as_deref() == Some("echo hi"))
        );
    }
}

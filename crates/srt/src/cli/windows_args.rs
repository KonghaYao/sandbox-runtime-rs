use super::Output;

const INSTALL_HELP: &str = "Usage: srt windows-install [options]\n\nWindows: provision the `srt-sandbox` user account + install WFP filters (one\nUAC prompt), then make your user profile readable to sandboxed commands, except\nfor credential stores (no elevation; minutes on a large profile the first\ntime). No logout needed. Run it again after upgrading sandbox-runtime when a\ncommand asks for it, or to bring the profile read grant up to date: it upgrades\nthe existing install in place.\n\nOptions:\n  --sublayer-guid <guid>      WFP sublayer GUID\n  --proxy-port-range <lo-hi>  loopback PERMIT port range (e.g. 60080-60089)\n  --allow-loopback            let sandboxed commands connect to any localhost\n                              port (default: off); must match\n                              network.allowLocalBinding\n  --sandbox-user <name>       name for the sandbox user account (default:\n                              srt-sandbox)\n  --force                     replace an existing install with different config\n  --profile-exclude <path>    a path inside your profile to keep unreadable in\n                              addition to the built-in exclusions (repeatable)\n                              (default: [])\n  --profile-include <path>    a directory inside your profile to make readable\n                              in addition to the built-in list of per-user tool\n                              directories (repeatable) (default: [])\n  --skip-profile-grant        install the account and the filters only;\n                              sandboxed commands then read nothing in your\n                              profile (use this on a computer other people have\n                              accounts on)\n  -h, --help                  display help for command\n";
const UNINSTALL_HELP: &str = "Usage: srt windows-uninstall [options]\n\nWindows: remove WFP filters + the `srt-sandbox` account (one UAC prompt).\n\nOptions:\n  --sublayer-guid <guid>  WFP sublayer GUID\n  -h, --help              display help for command\n";

pub fn run(command: &str, args: &[String], help: bool) -> Output {
    let install = command == "windows-install";
    let mut unknown = None;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let (name, attached) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(a, b)| (a, Some(b)));
        let placeholder = match name {
            "--sublayer-guid" => Some("guid"),
            "--proxy-port-range" if install => Some("lo-hi"),
            "--sandbox-user" if install => Some("name"),
            "--profile-exclude" | "--profile-include" if install => Some("path"),
            _ => None,
        };
        if let Some(placeholder) = placeholder {
            if attached.is_none() {
                i += 1;
                if i == args.len() {
                    return Output::error(
                        1,
                        format!("error: option '{name} <{placeholder}>' argument missing\n"),
                    );
                }
            }
        } else if arg.starts_with('-')
            && arg != "-"
            && !(install
                && attached.is_none()
                && matches!(
                    name,
                    "--allow-loopback" | "--force" | "--skip-profile-grant"
                ))
        {
            unknown.get_or_insert(arg);
        }
        i += 1;
    }
    if help {
        return Output::stdout(if install {
            INSTALL_HELP
        } else {
            UNINSTALL_HELP
        });
    }
    if let Some(arg) = unknown {
        return Output::error(1, format!("error: unknown option '{arg}'\n"));
    }
    #[cfg(windows)]
    return super::windows_management::run(install, args);
    #[cfg(not(windows))]
    Output::error(
        1,
        "Error: Windows sandbox management is not available in this build\n",
    )
}

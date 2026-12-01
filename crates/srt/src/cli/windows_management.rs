use super::Output;
use serde_json::Value;
use srt_platform::windows::{Helper, install_error, management_exit, process};
use std::time::Duration;

pub fn run(install: bool, args: &[String]) -> Output {
    match manage(install, args) {
        Ok(output) => output,
        Err(error) => Output::error(1, format!("Error: {error}\n")),
    }
}
fn manage(install: bool, args: &[String]) -> Result<Output, Box<dyn std::error::Error>> {
    let helper = Helper::resolve(&serde_json::json!({}))?;
    let srt_platform::windows::Management {
        action,
        profile,
        status,
        skip_profile: skip,
    } = srt_platform::windows::management_args(install, args);
    let result = process::run(&helper, &action, None, Duration::from_secs(900)).map_err(|error| {
        if install && error.code == "srt_win_timeout" {
            srt_platform::windows::Error::new("install_timeout", "srt-win install timed out — the UAC prompt may still be open. Re-run when ready to grant elevation.")
        } else { error }
    })?;
    let code = management_exit(result.code);
    if code == 2 {
        return Ok(Output::error(
            2,
            if install {
                "Install cancelled at the UAC prompt. Nothing changed.\n"
            } else {
                "Uninstall cancelled at the UAC prompt.\n"
            },
        ));
    }
    if code != 0 {
        return Ok(Output::error(
            1,
            if install {
                format!(
                    "Error: {}: srt-win install failed (exit {})\n",
                    install_error(result.code),
                    result.code
                )
            } else {
                format!(
                    "Error: uninstall_failed: srt-win uninstall failed (exit {})\n",
                    result.code
                )
            },
        ));
    }
    if !install {
        return Ok(Output::stdout(
            "WFP filters and `srt-sandbox` account removed.\n",
        ));
    }
    let state = process::json(&helper, &status, Duration::from_secs(15))?;
    let user = &state["user"];
    let real = user["real_user_sid"].as_str();
    let session = user["session_user_sid"].as_str();
    let reason = if skip {
        Some("skipProfileGrant was set")
    } else if real.is_some_and(|s| ["S-1-5-18", "S-1-5-19", "S-1-5-20"].contains(&s)) {
        Some("the install ran as a service account; run the install as the session owner")
    } else if !real
        .zip(session)
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
    {
        Some(
            "the installing account could not be confirmed as the session owner; no profile was granted",
        )
    } else {
        None
    };
    let grant = if let Some(reason) = reason {
        format!("NOT applied — {reason}")
    } else {
        let home = std::env::var("USERPROFILE").unwrap_or_default();
        eprintln!(
            "Making the tool directories of {home} readable to sandboxed commands on this machine. Package-manager configuration can hold feed tokens. Documents, Desktop, Downloads and credential stores remain excluded. Skip with --skip-profile-grant; undo with `srt --srt-win profile forget`."
        );
        let result = process::run(&helper, &profile, None, Duration::from_secs(600))?;
        if result.code != 0 {
            return Ok(Output::error(
                1,
                format!(
                    "Error: profile_grant_failed: The Windows sandbox is installed, but the read grant on your user profile could not be applied (exit {}). No session starts until it is complete. Run the install again to finish it.\n",
                    result.code
                ),
            ));
        }
        let raw: Value = serde_json::from_slice(&result.stdout)?;
        format!(
            "applied to {} ({} directories, {} excluded, {} skipped)",
            raw["profile"].as_str().unwrap_or("unknown"),
            raw["granted"],
            raw["denied"],
            raw["skipped"].as_array().map_or(0, Vec::len)
        )
    };
    let sid = user
        .pointer("/user/sid")
        .and_then(Value::as_str)
        .map(|s| format!(" ({s})"))
        .unwrap_or_default();
    let provisioned =
        user.pointer("/user/exists") == Some(&Value::Bool(true)) && user["cred_present"] == true;
    let wfp = &state["wfp"];
    let range = wfp["port_range"]
        .as_array()
        .filter(|a| a.len() == 2)
        .map(|a| format!(", port range {}-{}", a[0], a[1]))
        .unwrap_or_default();
    if wfp["allow_loopback"] == true {
        eprintln!("{}", srt_platform::windows::ALLOW_LOOPBACK_EFFECT);
    }
    Ok(Output::stdout(format!(
        "Installed.\n  sandbox user: {}{sid}\n  WFP:   {}, {} filters{range}\n  profile read grant: {grant}\n\nNo logout needed — the WFP filter keys on the dedicated `srt-sandbox` user's SID, so your network is unaffected.\n",
        if provisioned {
            "provisioned"
        } else {
            "MISSING"
        },
        wfp["state"].as_str().unwrap_or("unknown"),
        wfp["filters"]
    )))
}

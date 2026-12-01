#![forbid(unsafe_code)]
use std::{
    path::PathBuf,
    process::{Command, ExitCode},
};
fn main() -> ExitCode {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let mut args = std::env::args().skip(1);
    let mut command = match args.next().as_deref() {
        Some("gen-golden") => {
            let mut c = Command::new("bun");
            c.arg(root.join("xtask/generate.ts"));
            c
        }
        Some("diff") => {
            let mut c = Command::new("cargo");
            c.args(["test", "--workspace"]);
            c
        }
        _ => {
            eprintln!("用法：cargo run -p xtask -- gen-golden | diff");
            return ExitCode::FAILURE;
        }
    };
    match command.current_dir(root).status() {
        Ok(s) if s.success() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

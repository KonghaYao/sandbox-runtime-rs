pub mod help;
pub mod parse;
pub mod proxy_args;
mod suggest;
mod windows_args;
#[cfg(windows)]
mod windows_management;

#[derive(Debug, Default)]
pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}
impl Output {
    pub fn stdout(s: impl Into<String>) -> Self {
        Self {
            stdout: s.into(),
            ..Self::default()
        }
    }
    pub fn error(code: i32, s: impl Into<String>) -> Self {
        Self {
            code,
            stderr: s.into(),
            stdout: String::new(),
        }
    }
}
pub fn run(args: &[String]) -> Output {
    match parse::parse(args) {
        Ok(parse::Action::Version) => Output::stdout(format!("{}\n", crate::version::VERSION)),
        Ok(parse::Action::Help) => Output::stdout(help::MAIN),
        Ok(parse::Action::Proxy(args)) => proxy_args::run(&args),
        Ok(parse::Action::Windows(name, args, help)) => windows_args::run(&name, &args, help),
        Ok(parse::Action::Run(options)) => crate::manager::run::run(options),
        Err(s) => Output::error(1, s),
    }
}

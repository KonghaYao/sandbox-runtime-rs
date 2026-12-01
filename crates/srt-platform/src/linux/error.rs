use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileErrorCode {
    TooManyArguments,
    NulInPath,
    ArgsFileUnavailable,
    CommandTooLong,
}
impl ProfileErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TooManyArguments => "too_many_arguments",
            Self::NulInPath => "nul_in_path",
            Self::ArgsFileUnavailable => "args_file_unavailable",
            Self::CommandTooLong => "command_too_long",
        }
    }
}
#[derive(Debug)]
pub struct ProfileError {
    pub code: ProfileErrorCode,
    pub message: String,
}
impl ProfileError {
    pub(super) fn new(code: ProfileErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.message.fmt(f)
    }
}
impl std::error::Error for ProfileError {}

#![cfg_attr(target_os = "linux", deny(unsafe_code))]
#![cfg_attr(not(target_os = "linux"), forbid(unsafe_code))]

pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;

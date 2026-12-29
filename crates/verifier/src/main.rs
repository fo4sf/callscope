//! Private outbound verifier. No local listener, executable upload, scripting
//! interface or fallback to launching a compiler on the unrestricted host.
#[cfg(any(windows,test))]
mod compare;
#[cfg(windows)]
mod http;
#[cfg(windows)]
mod sandbox;
#[cfg(windows)]
mod worker;
#[cfg(windows)]
mod operator;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match worker::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("callscope-verifier: {message}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("callscope-verifier requires Windows and MSVC. No compiler was started.");
    std::process::ExitCode::FAILURE
}

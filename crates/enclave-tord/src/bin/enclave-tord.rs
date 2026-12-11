//! `enclave-tord`: see the library ([`enclave_tord::daemon::main_with`]).

fn main() -> std::process::ExitCode {
    // arti's log, for CI's live checks (feature `arti-log`).
    #[cfg(feature = "arti-log")]
    if let Ok(filter) = std::env::var("ENCLAVE_TOR_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .try_init();
    }
    // Addresses and identities unscrubbed in that log (diagnosis only: a
    // bridge's real identity when its line names the wrong one).
    #[cfg(feature = "arti-log")]
    let _unsafe_log = std::env::var_os("ENCLAVE_TOR_LOG_UNSAFE")
        .and_then(|_| safelog::disable_safe_logging().ok());
    enclave_tord::daemon::main_with(std::env::args().skip(1).collect())
}

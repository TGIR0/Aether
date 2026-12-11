#![recursion_limit = "256"]

use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let workers = aether::sysprofile::tokio_worker_threads();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("Error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(aether::run());
    runtime.shutdown_timeout(Duration::from_secs(5));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {}", error.detail());
            ExitCode::from(error.exit_code())
        }
    }
}

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    messenger_server::cli::run_from_env().await
}

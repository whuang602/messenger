use std::process::ExitCode;

fn main() -> ExitCode {
    // Capture local timezone offset while single-threaded before Tokio spawns worker threads.
    messenger_server::cli::format::init_local_offset();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build Tokio runtime")
        .block_on(messenger_server::cli::run_from_env())
}

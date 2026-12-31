//! Thin binary entry point. CLI parsing/dispatch lives in `cli.rs`.
mod cli;

fn main() {
    cli::run_main();
}

mod cli;
mod discover;
mod engine;
mod external;
mod fs;
mod guard;
mod index;
mod model;
mod policy;

use clap::Parser;

fn main() {
    let result = cli::Args::parse().validate().and_then(engine::run);
    let code = match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("cache-clean: {error:#}");
            2
        }
    };
    std::process::exit(code);
}

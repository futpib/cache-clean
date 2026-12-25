mod actions;
mod cli;
mod config;
mod discover;
mod engine;
mod external;
mod fs;
mod guard;
mod index;
mod model;
mod policy;
mod report;
mod rules;

use clap::Parser;

fn main() {
    let args = cli::Args::parse();
    if args.print_defaults {
        print!("{}", config::DEFAULTS);
        return;
    }
    let result = args.validate().and_then(engine::run);
    let code = match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("cache-clean: {error:#}");
            2
        }
    };
    std::process::exit(code);
}

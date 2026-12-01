mod cli;
mod gui;

use clap::Parser;

fn main() -> anyhow::Result<()> {
    let args = cli::Args::parse();
    match args.command {
        Some(cmd) => cli::run(cmd),
        None => gui::run(match args.demo {
            Some(p) => gui::Source::Demo(p),
            None => gui::Source::Live,
        }),
    }
}

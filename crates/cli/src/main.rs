//! Docker-style CLI (`wasmos`) for pulling, inspecting, loading, and running
//! `linux/wasm64` OCI container images, each run as one OS on an in-process Host.

mod args;
mod commands;
mod console;
mod daemon;
mod host_signals;
mod inspect;
mod network;
mod terminal;

use std::io::{self, Write};
use std::process::ExitCode;

use clap::Parser;
use wasmos_oci::ImageStore;

use crate::args::{resolve_store_dir, Cli, Commands};
use crate::commands::{cmd_images, cmd_import, cmd_load, cmd_pull, cmd_run, cmd_tag};
use crate::daemon::cmd_daemon;
use crate::inspect::cmd_inspect;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let store_dir = resolve_store_dir(cli.store_dir);
    let store = ImageStore::new(store_dir.clone());

    let res = match cli.command {
        Commands::Pull { image } => cmd_pull(&store, &image),
        Commands::Run(args) => cmd_run(&store, *args).await,
        Commands::Images => cmd_images(&store),
        Commands::Load(args) => cmd_load(&store, &args.input),
        Commands::Import(args) => {
            cmd_import(&store, &args.file, &args.reference, args.workdir, args.cmd)
        }
        Commands::Tag {
            source_image,
            target_image,
        } => cmd_tag(&store, &source_image, &target_image),
        Commands::Inspect { image, exe } => cmd_inspect(&store, &image, exe.as_deref()).await,
        Commands::Daemon(args) => cmd_daemon(&store_dir, args).await,
    };

    match res {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            let _ = writeln!(io::stderr(), "wasmos: {msg}");
            ExitCode::from(1)
        }
    }
}

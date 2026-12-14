//! Docker-style CLI (`wasmos`) for pulling, inspecting, loading, and running
//! `linux/wasm64` OCI container images, either as a client of `wasmosd` or on an in-process Host.

mod args;
mod attach;
mod client;
mod commands;
mod console;
mod daemon;
mod host_signals;
mod inspect;
mod manage;
mod network;
mod observe;
mod terminal;

use std::io::{self, Write};
use std::process::ExitCode;

use clap::Parser;
use wasmos_oci::ImageStore;

use crate::args::{resolve_store_dir, Cli, Commands};
use crate::commands::{cmd_images, cmd_import, cmd_load, cmd_pull, cmd_run, cmd_tag};
use crate::daemon::cmd_daemon;
use crate::inspect::cmd_inspect;
use crate::manage::{
    cmd_attach, cmd_kill, cmd_network, cmd_ps, cmd_rm, cmd_start, cmd_stop, cmd_wait,
};
use crate::observe::{cmd_events, cmd_stats};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let store_dir = resolve_store_dir(cli.store_dir);
    let socket = cli.socket;
    let store = ImageStore::new(store_dir.clone());

    let res = match cli.command {
        Commands::Pull { image } => cmd_pull(&store, &image),
        Commands::Run(args) => cmd_run(&store, &store_dir, socket.as_deref(), *args).await,
        Commands::Ps(args) => cmd_ps(&store_dir, socket.as_deref(), args).await,
        Commands::Attach(args) => cmd_attach(&store_dir, socket.as_deref(), args).await,
        Commands::Start { target } => cmd_start(&store_dir, socket.as_deref(), &target).await,
        Commands::Stop(args) => cmd_stop(&store_dir, socket.as_deref(), args).await,
        Commands::Kill(args) => cmd_kill(&store_dir, socket.as_deref(), args).await,
        Commands::Rm(args) => cmd_rm(&store_dir, socket.as_deref(), args).await,
        Commands::Wait { targets } => cmd_wait(&store_dir, socket.as_deref(), &targets).await,
        Commands::Stats(args) => cmd_stats(&store_dir, socket.as_deref(), args).await,
        Commands::Events(args) => cmd_events(&store_dir, socket.as_deref(), args).await,
        Commands::Network(args) => cmd_network(&store_dir, socket.as_deref(), args).await,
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
        Commands::Daemon(args) => cmd_daemon(&store_dir, socket.as_deref(), args).await,
    };

    match res {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            let _ = writeln!(io::stderr(), "wasmos: {msg}");
            ExitCode::from(1)
        }
    }
}

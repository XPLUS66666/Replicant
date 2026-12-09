use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use zword::capsule;

#[derive(Parser)]
#[command(about = "Prototype for sealed native sweep capsules")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Cold {
        source: String,
        #[arg(long)]
        capsule: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Author a fresh native store and an independently published TSV.
    ColdCapsuleStore {
        source: String,
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    ColdNative {
        source: String,
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Seal {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        binary_id: String,
        #[arg(long)]
        sweep_id: String,
        #[arg(long)]
        capsule: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Restore a verified capsule into a fresh disposable store.
    RestoreScratch {
        #[arg(long)]
        capsule: PathBuf,
        #[arg(long)]
        sha256: String,
        #[arg(long)]
        store: PathBuf,
    },
    Replay {
        #[arg(long)]
        capsule: PathBuf,
        #[arg(long)]
        sha256: String,
        #[arg(long)]
        output: PathBuf,
    },
}

#[path = "zword_mcp/panic_hook.rs"]
mod panic_hook;

fn main() -> Result<()> {
    panic_hook::install();
    let receipt = match Cli::parse().command {
        Command::Cold {
            source,
            capsule: path,
            output,
        } => {
            println!(
                "{}",
                serde_json::to_string(&capsule::cold(&source, &path, &output)?)?
            );
            return Ok(());
        }
        Command::ColdCapsuleStore {
            source,
            store,
            output,
        } => {
            println!(
                "{}",
                serde_json::to_string(&capsule::cold_capsule_store(&source, &store, &output)?)?
            );
            return Ok(());
        }
        Command::ColdNative {
            source,
            store,
            output,
        } => {
            println!(
                "{}",
                serde_json::to_string(&capsule::cold_native(&source, &store, &output)?)?
            );
            return Ok(());
        }
        Command::Seal {
            store,
            binary_id,
            sweep_id,
            capsule: path,
            output,
        } => capsule::seal_store(&store, &binary_id, &sweep_id, &path, &output)?,
        Command::RestoreScratch {
            capsule: path,
            sha256,
            store,
        } => capsule::restore_scratch(&path, &sha256, &store)?,
        Command::Replay {
            capsule: path,
            sha256,
            output,
        } => capsule::replay(&path, &sha256, &output)?,
    };
    println!("{}", serde_json::to_string(&receipt)?);
    Ok(())
}

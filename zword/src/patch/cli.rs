//! Arguments and handlers of the CLI's patch commands: `assemble`, `patch`,
//! `patches`, `patch-preview` and `patch-write`. The target (binary ID or
//! path, store) is the CLI's one-call target.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use super::{EditRequest, OpRequest, parse_u64_text};
use crate::annotations::Source;
use crate::onecall::Session;

#[derive(clap::Args, Debug, Clone)]
pub struct AssembleArgs {
    /// The address the code will be at (0x...). Default 0.
    #[arg(long, default_value = "0")]
    pub at: String,
    /// The instructions, separated by ; or newlines.
    #[arg(default_value = "")]
    pub text: String,
    /// Also list every supported instruction form.
    #[arg(long)]
    pub forms: bool,
}

pub fn assemble(session: &Session<'_>, args: &AssembleArgs) -> Result<Value> {
    let address = parse_u64_text(&args.at)?;
    if args.text.trim().is_empty() && args.forms {
        let input = super::read_input(session.root, session.binary_id, false)?;
        return Ok(match input {
            Ok(input) => serde_json::json!({
                "status": "complete", "architecture": input.arch.name(),
                "forms": super::asm::forms(input.arch),
                "not_supported": super::asm::unsupported_summary(input.arch)}),
            Err(reply) => reply,
        });
    }
    super::tools::assemble(session, address, &args.text, args.forms)
}

/// `zword assemble x86_64|aarch64 ...`: no binary.
pub fn assemble_arch(arch: &str, args: &AssembleArgs) -> Result<Value> {
    let arch = super::asm::Arch::parse(arch)?;
    let address = parse_u64_text(&args.at)?;
    if args.text.trim().is_empty() && args.forms {
        return Ok(serde_json::json!({
            "status": "complete", "architecture": arch.name(),
            "forms": super::asm::forms(arch),
            "not_supported": super::asm::unsupported_summary(arch)}));
    }
    Ok(super::tools::assemble_arch(
        arch, address, &args.text, args.forms,
    ))
}

#[derive(clap::Args, Debug, Clone)]
pub struct PatchArgs {
    /// The patch set to change (created on first use).
    #[arg(long)]
    pub set: String,
    /// The address of a bytes, assemble or fill operation (0x...).
    #[arg(long)]
    pub at: Option<String>,
    /// New bytes in hex.
    #[arg(long, conflicts_with_all = ["asm", "fill"])]
    pub bytes: Option<String>,
    /// Instructions to assemble at --at (separated by ;).
    #[arg(long, conflicts_with = "fill")]
    pub asm: Option<String>,
    /// Fill this many bytes at --at with --value.
    #[arg(long)]
    pub fill: Option<u64>,
    /// The fill value: nop (default) or a byte (0x00 to 0xff).
    #[arg(long, default_value = "nop")]
    pub value: String,
    /// assemble: how many original instructions may be overwritten (default:
    /// the fewest that hold the code, at most as many as the text has).
    #[arg(long)]
    pub replace: Option<u64>,
    /// Override the boundary, overrun, next-function and branch-target checks.
    #[arg(long)]
    pub force: bool,
    /// Remove the operation with this id.
    #[arg(long)]
    pub remove_op: Vec<u64>,
    /// Remove the whole set.
    #[arg(long)]
    pub drop: bool,
    /// A JSON array of operations, or @FILE: {"kind": "bytes"|"assemble"|
    /// "fill"|"remove", "address", "hex", "text", "replace", "force",
    /// "length", "value", "id"}.
    #[arg(long)]
    pub ops: Option<String>,
    /// A description of the set.
    #[arg(long)]
    pub description: Option<String>,
    /// Apply only if the set is at this version (0: it must not exist yet).
    #[arg(long)]
    pub expected_version: Option<u64>,
    /// user (default) or agent.
    #[arg(long, default_value = "user", value_parser = ["user", "agent"])]
    pub by: String,
}

impl PatchArgs {
    pub fn request(&self) -> Result<EditRequest> {
        let mut ops = Vec::new();
        if let Some(text) = &self.ops {
            let text = match text.strip_prefix('@') {
                Some(path) => {
                    std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?
                }
                None => text.clone(),
            };
            anyhow::ensure!(text.len() <= 4 * 1024 * 1024, "--ops is at most 4 MiB");
            let value: Value = serde_json::from_str(&text).context("--ops is not JSON")?;
            let items = match value {
                Value::Array(items) => items,
                other => vec![other],
            };
            for item in &items {
                ops.push(OpRequest::from_json(item)?);
            }
        }
        let address = || -> Result<u64> {
            parse_u64_text(self.at.as_deref().context("--at gives the address")?)
        };
        if let Some(hex) = &self.bytes {
            ops.push(OpRequest::Bytes {
                address: address()?,
                hex: hex.clone(),
            });
        }
        if let Some(text) = &self.asm {
            ops.push(OpRequest::Assemble {
                address: address()?,
                text: text.clone(),
                replace: self.replace,
                force: self.force,
            });
        }
        if let Some(length) = self.fill {
            ops.push(OpRequest::Fill {
                address: address()?,
                length,
                value: self.value.clone(),
                force: self.force,
            });
        }
        for id in &self.remove_op {
            ops.push(OpRequest::Remove { id: *id });
        }
        if ops.is_empty() && !self.drop && self.description.is_none() {
            bail!(
                "give an operation (--bytes, --asm, --fill, --remove-op, --ops), --drop or --description"
            );
        }
        Ok(EditRequest {
            set: self.set.clone(),
            ops,
            drop: self.drop,
            description: self.description.clone(),
            expected_version: self.expected_version,
            by: self.by.parse::<Source>()?,
            author: None,
        })
    }
}

pub fn patch(session: &Session<'_>, args: &PatchArgs) -> Result<Value> {
    super::edit(session, &args.request()?)
}

#[derive(clap::Args, Debug, Clone)]
pub struct PatchesArgs {
    /// One set's operations; without it, the list of sets.
    #[arg(long)]
    pub set: Option<String>,
    #[arg(long, default_value_t = 0)]
    pub offset: usize,
    #[arg(long, default_value_t = 32)]
    pub limit: usize,
    /// Include each operation's assembled rows.
    #[arg(long)]
    pub full: bool,
}

pub fn patches(session: &Session<'_>, args: &PatchesArgs) -> Result<Value> {
    super::list(
        session,
        args.set.as_deref(),
        args.offset,
        args.limit,
        args.full,
    )
}

#[derive(clap::Args, Debug, Clone)]
pub struct PreviewArgs {
    #[arg(long)]
    pub set: String,
    /// The first affected function (or range) to show.
    #[arg(long, default_value_t = 0)]
    pub offset: usize,
    /// Affected functions per page (1 to 16).
    #[arg(long, default_value_t = 4)]
    pub limit: usize,
    /// Up to 2,000 diff lines per function instead of 200.
    #[arg(long)]
    pub full: bool,
    /// Skip the pseudocode diff (disassembly only).
    #[arg(long)]
    pub no_pseudocode: bool,
}

pub fn preview(session: &Session<'_>, args: &PreviewArgs) -> Result<Value> {
    super::preview::preview(
        session,
        &args.set,
        &super::preview::PreviewOptions {
            offset: args.offset,
            limit: args.limit,
            max_lines: if args.full { 2000 } else { 200 },
            pseudocode: !args.no_pseudocode,
        },
    )
}

#[derive(clap::Args, Debug, Clone)]
pub struct WriteArgs {
    #[arg(long)]
    pub set: String,
    /// The patched copy to write (never the original, never in the store).
    #[arg(long)]
    pub out: PathBuf,
    /// Replace an existing file at --out (never the original input).
    #[arg(long)]
    pub overwrite: bool,
    /// Show up to 1 KiB of each changed range instead of 32 bytes.
    #[arg(long)]
    pub full: bool,
}

pub fn write(session: &Session<'_>, args: &WriteArgs) -> Result<Value> {
    super::write::write(session, &args.set, &args.out, args.overwrite, args.full)
}

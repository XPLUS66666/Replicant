//! Replies of the patch tools shared by the CLI and the MCP server.

use anyhow::Result;
use serde_json::{Value, json};

use super::asm::{self, Arch, Symbol};
use super::{read_input, resolver, unsupported};
use crate::onecall::{Session, hex};

/// Assemble without a binary: no names resolve.
pub fn assemble_arch(arch: Arch, address: u64, text: &str, forms: bool) -> Value {
    let none = |_: &str| -> Option<Symbol> { None };
    reply(arch, address, text, forms, &none, None)
}

/// Assemble at an address of a binary: its architecture, its names.
pub fn assemble(session: &Session<'_>, address: u64, text: &str, forms: bool) -> Result<Value> {
    let input = match read_input(session.root, session.binary_id, false)? {
        Ok(input) => input,
        Err(reply) => return Ok(reply),
    };
    let index = match session.functions(0, 1)? {
        Ok(index) => Some(index),
        Err(reply) => return Ok(reply),
    };
    let annotated = crate::annotations::load(session.root, session.binary_id).ok();
    let names = resolver(index.as_deref(), annotated.as_deref());
    let mut value = reply(
        input.arch,
        address,
        text,
        forms,
        &names,
        Some(session.binary_id),
    );
    // Where the address is in the file, as information.
    match input.layout.locate(address, 1) {
        Ok(located) => {
            value["at"] = json!({"file_offset": hex(located.file_offset), "region": located.mapping,
                "executable": located.executable});
        }
        Err((kind, message)) => {
            value["at"] = json!({"patchable": false, "reason": kind, "message": message});
        }
    }
    Ok(value)
}

fn reply(
    arch: Arch,
    address: u64,
    text: &str,
    forms: bool,
    names: &dyn Fn(&str) -> Option<Symbol>,
    binary_id: Option<&str>,
) -> Value {
    let mut value = match asm::assemble(arch, address, text, names) {
        Ok(rows) => {
            let bytes: Vec<u8> = rows.iter().flat_map(|row| row.bytes.clone()).collect();
            json!({
                "status": "complete",
                "architecture": arch.name(),
                "address": hex(address),
                "length": bytes.len(),
                "bytes": asm::hex_bytes(&bytes),
                "instructions": rows.iter().map(asm::Assembled::json).collect::<Vec<_>>(),
                "check": "every encoding was decoded again by zword's decoder and matched what was asked; decoded is the decoder's text",
            })
        }
        Err((index, error)) => json!({
            "status": if error.status() == "unsupported" { "unsupported" } else if error.status() == "failed" { "failed" } else { "invalid" },
            "architecture": arch.name(),
            "address": hex(address),
            "instruction": index + 1,
            "reason": error.status(),
            "message": error.message(),
            "supported": asm::unsupported_summary(arch),
        }),
    };
    if let Some(binary_id) = binary_id {
        value["binary_id"] = json!(binary_id);
    }
    if forms {
        value["forms"] = json!(asm::forms(arch));
        value["not_supported"] = json!(asm::unsupported_summary(arch));
    }
    value
}

/// An unsupported reply for a binary of no assemblable architecture.
pub fn unsupported_binary(binary_id: &str, message: &str) -> Value {
    unsupported(binary_id, message)
}

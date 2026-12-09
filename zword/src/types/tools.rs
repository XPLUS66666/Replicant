//! The type tools shared by the CLI and the MCP server: `define_types`,
//! `types`, `apply_type`, `remove_types` (and `load_debug_info` in
//! [`super::debug`]). Every write is one annotation revision.

use std::{collections::BTreeSet, path::Path};

use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};

use super::{
    builtin::{self, Platform},
    c::{self, ParseOptions, Resolver},
    layout,
    model::{Abi, DefKind, Signature, Ty, TypeDef},
    store::{self, Resolvers},
};
use crate::{
    annotations::{self, Applied, Edit, WriteOptions, address_key, load, tools::Writer},
    decomp_store,
    decompile::tokens::TokenKind,
    lookup::OpenedImage,
    onecall::{self, DecompileOptions, Detail, Session, Subject},
};

pub const DEFAULT_LIST: usize = 32;
pub const MAX_LIST: usize = 256;
/// Bytes of rows one listing returns before it pages.
const MAX_LIST_BYTES: usize = 256 * 1024;
/// Pseudocode lines read to check a variable identifier.
const MAX_CHECKED_LINES: usize = 1 << 20;

pub(crate) fn parse_address(text: &str) -> Result<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    ensure!(
        (1..=16).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit()),
        "address must be 1 to 16 hexadecimal digits, as 0x401000"
    );
    Ok(u64::from_str_radix(digits, 16)?)
}

pub(crate) fn options(writer: &Writer) -> WriteOptions<'_> {
    WriteOptions {
        by: writer.by,
        author: writer.author.as_deref(),
        expected_revision: writer.expected_revision,
    }
}

/// The image's format, architecture, ABI and platform.
pub struct Target {
    pub format: String,
    pub architecture: String,
    pub abi: Abi,
    pub platform: Platform,
    pub path: std::path::PathBuf,
}

/// Open the binary to learn its ABI. `Err(answer)` is an unsupported
/// answer.
pub fn target(session: &Session<'_>) -> Result<std::result::Result<Target, Value>> {
    let (path, opened) = (session.open)()?;
    let image = match opened {
        OpenedImage::Image(image) => image,
        OpenedImage::Unsupported(message) => {
            return Ok(Err(json!({
                "status": "unsupported",
                "binary_id": session.binary_id,
                "message": message,
            })));
        }
    };
    let format = image.info.format.clone();
    let architecture = image.info.architecture.clone();
    let Some((abi, platform)) = store::abi_for(&format, &architecture) else {
        return Ok(Err(json!({
            "status": "unsupported",
            "binary_id": session.binary_id,
            "format": format,
            "architecture": architecture,
            "message": "Types are laid out for ELF, PE and Mach-O images of x86-64, AArch64, x86 and 32-bit ARM; this image is not one of them.",
        })));
    };
    Ok(Ok(Target {
        format,
        architecture,
        abi,
        platform,
        path,
    }))
}

fn config_edit(target: &Target) -> Edit {
    Edit::set(
        store::CONFIG,
        store::CONFIG_KEY,
        store::config_value(
            &target.abi,
            target.platform,
            &target.format,
            &target.architecture,
        ),
    )
}

fn layout_json(def: &TypeDef, abi: &Abi, resolver: &dyn Resolver, source: &str) -> Value {
    let mut value = json!({
        "kind": def.kind.keyword(),
        "name": def.name,
        "source": source,
    });
    if def.anonymous {
        value["anonymous"] = json!(true);
    }
    if def.declaration_only {
        value["declaration_only"] = json!(true);
    }
    if let Some(size) = def.size {
        value["size"] = json!(size);
    }
    if let Some(align) = def.align {
        value["align"] = json!(align);
    }
    if let Some(pack) = def.pack {
        value["pack"] = json!(pack);
    }
    match def.kind {
        DefKind::Struct | DefKind::Union => {
            value["fields"] = json!(store::layout_rows(def, abi, resolver));
        }
        DefKind::Enum => {
            value["enumerators"] = json!(
                def.enumerators
                    .iter()
                    .map(|(name, number)| json!([name, number]))
                    .collect::<Vec<_>>()
            );
        }
        DefKind::Typedef => {
            if let Some(target) = &def.target {
                value["type"] = json!(c::render(target, ""));
                if let Some((size, align)) = layout::size_align(target, abi, resolver) {
                    value["size"] = json!(size);
                    value["align"] = json!(align);
                }
            }
        }
    }
    value
}

fn applied_status(applied: &Applied) -> (&'static str, u64) {
    match applied {
        Applied::Applied { revision, .. } => ("applied", *revision),
        Applied::Unchanged { revision, .. } => ("unchanged", *revision),
        Applied::Rejected { revision, .. } => ("rejected", *revision),
        Applied::Conflict { revision, .. } => ("conflict", *revision),
    }
}

fn applied_errors(applied: &Applied) -> Value {
    match applied {
        Applied::Rejected { errors, .. } => json!(
            errors
                .iter()
                .take(32)
                .map(|error| json!({"index": error.index, "message": error.message}))
                .collect::<Vec<_>>()
        ),
        Applied::Conflict { expected, .. } => json!([{
            "message": format!("the annotation set is not at expected_revision {expected}")
        }]),
        _ => Value::Null,
    }
}

/// What a `define_types` call asks.
#[derive(Debug, Clone, Default)]
pub struct Define {
    pub c: String,
    pub pack: Option<u32>,
    /// Replace stored definitions of the same names (otherwise a name that
    /// is already defined differently is refused).
    pub replace: bool,
    /// Parse and lay out only; store nothing.
    pub check: bool,
}

/// Parse C declarations, lay them out for the binary's ABI and store them.
pub fn define(session: &Session<'_>, request: &Define, writer: &Writer) -> Result<Value> {
    ensure!(
        request
            .pack
            .is_none_or(|pack| pack.is_power_of_two() && pack <= 64),
        "pack must be 1, 2, 4, 8, 16, 32 or 64"
    );
    let target = match target(session)? {
        Ok(target) => target,
        Err(answer) => return Ok(answer),
    };
    let set = load(session.root, session.binary_id)?;
    let resolvers = Resolvers::new(&set, &target.abi, target.platform);
    let parsed = match c::parse(
        &request.c,
        &target.abi,
        &resolvers,
        ParseOptions { pack: request.pack },
    ) {
        Ok(parsed) => parsed,
        Err(diagnostics) => {
            return Ok(json!({
                "status": "rejected",
                "binary_id": session.binary_id,
                "errors": diagnostics.iter().map(|d| json!({
                    "line": d.line, "column": d.column, "message": d.message,
                })).collect::<Vec<_>>(),
                "message": "Nothing was stored: fix the declarations and send them again.",
            }));
        }
    };
    // Resolve the new definitions among themselves for the layout rows.
    let local = Local {
        defs: &parsed.types,
        then: &resolvers,
    };
    let mut rows = Vec::new();
    let mut edits = Vec::new();
    let mut refused = Vec::new();
    for def in &parsed.types {
        let kind = store::def_kind_name(def.kind);
        let value = store::def_to_json(def, store::DECLARED, &target.abi, &local, None);
        if let Some(existing) = set.get(kind, &def.name)
            && !request.replace
            && (existing.value["fields"] != value["fields"]
                || existing.value["type"] != value["type"]
                || existing.value["enumerators"] != value["enumerators"])
        {
            refused.push(json!({
                "kind": def.kind.keyword(),
                "name": def.name,
                "message": "already defined differently; pass replace true to replace it",
                "stored_source": existing.value["source"],
            }));
            continue;
        }
        if serde_json::to_vec(&value).map_or(usize::MAX, |bytes| bytes.len())
            > annotations::MAX_VALUE_BYTES
        {
            refused.push(json!({
                "kind": def.kind.keyword(), "name": def.name,
                "message": format!("the stored definition exceeds {} bytes", annotations::MAX_VALUE_BYTES),
            }));
            continue;
        }
        rows.push(layout_json(def, &target.abi, &local, store::DECLARED));
        edits.push(Edit::set(kind, def.name.clone(), value));
    }
    let mut answer = json!({
        "binary_id": session.binary_id,
        "abi": target.abi.name,
        "types": rows,
        "layout": "computed by zword for this ABI from the declarations given",
    });
    if !parsed.prototypes.is_empty() {
        answer["prototypes"] = json!(
            parsed
                .prototypes
                .iter()
                .map(|(name, sig)| json!(c::render_signature(name, sig)))
                .collect::<Vec<_>>()
        );
        answer["prototypes_note"] = json!(
            "Prototypes are checked, not stored: apply one to a function with apply_type signature."
        );
    }
    if !parsed.variables.is_empty() {
        answer["variables"] = json!(
            parsed
                .variables
                .iter()
                .map(|(name, ty)| json!(c::render(ty, name)))
                .collect::<Vec<_>>()
        );
    }
    if !parsed.warnings.is_empty() {
        answer["warnings"] = json!(
            parsed
                .warnings
                .iter()
                .take(32)
                .map(|d| json!({"line": d.line, "column": d.column, "message": d.message}))
                .collect::<Vec<_>>()
        );
    }
    if !refused.is_empty() {
        answer["refused"] = json!(refused);
    }
    if request.check || edits.is_empty() {
        answer["status"] = json!(if !refused.is_empty() {
            "rejected"
        } else {
            "checked"
        });
        if request.check {
            answer["message"] = json!("check: nothing was stored");
        }
        return Ok(answer);
    }
    if !refused.is_empty() {
        answer["status"] = json!("rejected");
        answer["message"] =
            json!("Nothing was stored: a call stores all of its definitions or none.");
        return Ok(answer);
    }
    edits.push(config_edit(&target));
    let applied = annotations::apply(session.root, session.binary_id, &edits, &options(writer))?;
    let (status, revision) = applied_status(&applied);
    answer["status"] = json!(status);
    answer["revision"] = json!(revision);
    if status == "rejected" || status == "conflict" {
        answer["errors"] = applied_errors(&applied);
    } else {
        answer["next"] = json!(
            "Apply a type with apply_type (a signature to a function, a type to a variable or a global); decompile then shows field names."
        );
    }
    Ok(answer)
}

/// Definitions of one call before the stored ones.
struct Local<'a> {
    defs: &'a [TypeDef],
    then: &'a dyn Resolver,
}

impl Resolver for Local<'_> {
    fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef> {
        self.defs
            .iter()
            .find(|def| def.kind == kind && def.name == name)
            .cloned()
            .or_else(|| self.then.lookup(kind, name))
    }
}

/// What a `types` listing asks.
#[derive(Debug, Clone, Default)]
pub struct Listing {
    /// One definition by name (any kind unless `kind`).
    pub name: Option<String>,
    /// struct, union, enum, typedef, signature, variable, global,
    /// debug_file.
    pub kind: Option<String>,
    /// Case-insensitive substring of names.
    pub query: Option<String>,
    /// Signature, variables and global of this address.
    pub address: Option<String>,
    /// List the built-in library instead of the stored types.
    pub builtin: bool,
    pub offset: usize,
    pub limit: usize,
    pub detail: Detail,
}

fn listing_kind(kind: &str) -> Result<&'static str> {
    Ok(match kind {
        "struct" => store::STRUCT,
        "union" => store::UNION,
        "enum" => store::ENUM,
        "typedef" => store::TYPEDEF,
        "signature" | "function_signature" => store::SIGNATURE,
        "variable" => store::VARIABLE,
        "global" => store::GLOBAL,
        "debug_file" => store::DEBUG_FILE,
        other => {
            if let Some(kind) = store::KINDS.iter().find(|kind| **kind == other) {
                kind
            } else {
                bail!(
                    "kind must be struct, union, enum, typedef, signature, variable, global or debug_file"
                )
            }
        }
    })
}

fn short_kind(kind: &str) -> &str {
    kind.strip_prefix("type.").unwrap_or(kind)
}

/// One stored entry as a listing row.
fn row(
    kind: &str,
    key: &str,
    entry: &annotations::Entry,
    detail: Detail,
    abi: &Abi,
    resolver: &dyn Resolver,
) -> Value {
    let value = &*store::unpack(&entry.value);
    let mut out = json!({
        "kind": short_kind(kind),
        "key": key,
        "source": value["source"],
        "by": entry.by.as_str(),
        "revision": entry.revision,
    });
    if let Some(def_kind) = store::def_kind_of(kind)
        && let Ok(def) = store::def_from_json(def_kind, key, value)
    {
        if detail == Detail::Full {
            let layout = layout_json(&def, abi, resolver, value["source"].as_str().unwrap_or(""));
            out["definition"] = layout;
        } else {
            out["size"] = value["size"].clone();
            if let Some(fields) = value["fields"].as_array() {
                out["field_count"] = json!(fields.len());
            }
        }
        out["decl"] = if value["decl"].is_null() {
            json!(c::render_def(&def))
        } else {
            value["decl"].clone()
        };
        if !value["debug_file"].is_null() {
            out["debug_file"] = value["debug_file"].clone();
        }
        return out;
    }
    match kind {
        store::SIGNATURE => {
            out["address"] = json!(key);
            out["name"] = value["name"].clone();
            out["decl"] = match (&value["decl"], store::signature_from_json(value)) {
                (Value::Null, Ok(signature)) => json!(c::render_signature(
                    value["name"].as_str().unwrap_or("f"),
                    &signature
                )),
                (decl, _) => decl.clone(),
            };
            if detail == Detail::Full {
                for field in [
                    "params",
                    "calling_convention",
                    "end",
                    "locals",
                    "slots",
                    "linkage_name",
                    "debug_file",
                ] {
                    if !value[field].is_null() {
                        out[field] = value[field].clone();
                    }
                }
            }
        }
        store::VARIABLE | store::GLOBAL => {
            if let Ok(ty) = store::ty_from_json(&value["type"]) {
                out["type"] = json!(c::render(&ty, ""));
                if let Some((size, _)) = layout::size_align(&ty, abi, resolver) {
                    out["size"] = json!(size);
                }
            }
            for field in ["name", "pin", "debug_file", "linkage_name"] {
                if !value[field].is_null() {
                    out[field] = value[field].clone();
                }
            }
        }
        _ => {
            out["value"] = value.clone();
        }
    }
    out
}

/// List, search and read types, signatures and applied types.
pub fn list(root: &Path, binary_id: &str, listing: &Listing) -> Result<Value> {
    ensure!(
        (1..=MAX_LIST).contains(&listing.limit),
        "limit must be between 1 and {MAX_LIST}"
    );
    let set = load(root, binary_id)?;
    let (abi, platform) = store::config_of(&set).unwrap_or((Abi::SYSV_X86_64, Platform::Posix));
    let resolvers = Resolvers::new(&set, &abi, platform);
    let query = listing.query.as_ref().map(|query| query.to_lowercase());
    let kinds: Vec<&str> = match &listing.kind {
        Some(kind) => vec![listing_kind(kind)?],
        None => store::KINDS
            .iter()
            .copied()
            .filter(|kind| *kind != store::CONFIG)
            .collect(),
    };
    if listing.builtin {
        let defs = builtin::builtins(platform, &abi);
        let matching: Vec<&TypeDef> = defs
            .iter()
            .filter(|def| {
                listing.name.as_ref().is_none_or(|name| &def.name == name)
                    && query
                        .as_ref()
                        .is_none_or(|query| def.name.to_lowercase().contains(query))
                    && listing.kind.as_ref().is_none_or(|kind| {
                        store::def_kind_of(kind).is_some_and(|kind| kind == def.kind)
                    })
            })
            .collect();
        let builtin = builtin::builtin_resolver(platform, &abi);
        let rows: Vec<Value> = matching
            .iter()
            .skip(listing.offset)
            .take(listing.limit)
            .map(|def| {
                let mut row = layout_json(def, &abi, &builtin, store::BUILTIN);
                if listing.detail == Detail::Brief {
                    if let Some(fields) = row.get("fields").and_then(Value::as_array) {
                        row["field_count"] = json!(fields.len());
                    }
                    row.as_object_mut().map(|row| row.remove("fields"));
                    row["decl"] = json!(c::render_def(def));
                }
                row
            })
            .collect();
        let end = listing.offset + rows.len();
        let mut answer = json!({
            "status": "complete",
            "binary_id": binary_id,
            "abi": abi.name,
            "platform": store::platform_name(platform),
            "source": "builtin",
            "total": matching.len(),
            "offset": listing.offset,
            "rows": rows,
            "note": "Built-in definitions are always available by name in define_types and apply_type; a stored definition of the same name shadows one.",
        });
        if end < matching.len() {
            answer["next_offset"] = json!(end);
        }
        return Ok(answer);
    }
    let address = listing.address.as_deref().map(parse_address).transpose()?;
    let mut rows = Vec::new();
    let mut total = 0usize;
    let mut bytes = 0usize;
    let mut next_offset = None;
    let mut counts = serde_json::Map::new();
    for kind in &kinds {
        let mut count = 0;
        for (key, entry) in set.kind(kind) {
            let matches = listing.name.as_ref().is_none_or(|name| {
                key == name || entry.value["name"].as_str() == Some(name.as_str())
            }) && query.as_ref().is_none_or(|query| {
                key.to_lowercase().contains(query)
                    || entry.value["name"]
                        .as_str()
                        .is_some_and(|name| name.to_lowercase().contains(query))
            }) && address.is_none_or(|address| {
                let own = address_key(address);
                key == own || key.starts_with(&format!("{own}/"))
            });
            if !matches {
                continue;
            }
            count += 1;
            if total >= listing.offset && rows.len() < listing.limit && next_offset.is_none() {
                let row = row(kind, key, entry, listing.detail, &abi, &resolvers);
                bytes += serde_json::to_vec(&row).map_or(0, |b| b.len());
                rows.push(row);
                if bytes > MAX_LIST_BYTES {
                    next_offset = Some(total + 1);
                }
            } else if total >= listing.offset && next_offset.is_none() {
                next_offset = Some(total);
            }
            total += 1;
        }
        if count > 0 {
            counts.insert(short_kind(kind).to_owned(), json!(count));
        }
    }
    let mut answer = json!({
        "status": "complete",
        "binary_id": binary_id,
        "revision": set.revision(),
        "abi": abi.name,
        "total": total,
        "offset": listing.offset,
        "counts": counts,
        "rows": rows,
        "note": "Types are stated by a user or an agent (source declared) or read from a debug file (source debug_info); zword infers none of them. Built-ins are listed with builtin true.",
    });
    if let Some(next) = next_offset {
        answer["next_offset"] = json!(next);
    }
    if total == 0 {
        answer["status"] = json!("not_found");
        if listing.name.is_some()
            && let Some(name) = &listing.name
        {
            let builtin = builtin::builtin_resolver(platform, &abi);
            for kind in [
                DefKind::Struct,
                DefKind::Union,
                DefKind::Enum,
                DefKind::Typedef,
            ] {
                if let Some(def) = builtin.get(kind, name) {
                    answer["status"] = json!("complete");
                    answer["rows"] = json!([layout_json(def, &abi, &builtin, store::BUILTIN)]);
                    answer["total"] = json!(1);
                    break;
                }
            }
        }
    }
    Ok(answer)
}

/// What an `apply_type` call asks. Exactly one of `signature`,
/// `variable` + `type_text`, or `global` + `type_text`.
#[derive(Debug, Clone, Default)]
pub struct Apply {
    pub address: String,
    /// A C prototype: `int parse(struct conn *c, int n)`.
    pub signature: Option<String>,
    /// The identifier the pseudocode prints (`rdi`, `v3`), or a stack
    /// slot (`rsp-0x20`).
    pub variable: Option<String>,
    /// The type of a variable or global: `struct conn *`.
    pub type_text: Option<String>,
    pub global: bool,
    /// A name for the variable or global.
    pub name: Option<String>,
}

/// The function at `address`: its entry, artifact and identifiers.
struct Pseudocode {
    entry: u64,
    artifact: String,
    identifiers: BTreeSet<String>,
}

fn pseudocode(
    session: &Session<'_>,
    address: u64,
) -> Result<std::result::Result<Pseudocode, Value>> {
    let answer = onecall::decompile(
        session,
        &Subject::Address(address),
        DecompileOptions {
            max_bytes: 1,
            tables_first: true,
            ..Default::default()
        },
    )?;
    let (Some(artifact), Some(entry)) = (
        answer["decompilation"]["artifact_id"].as_str(),
        answer["address"]
            .as_str()
            .and_then(|text| parse_address(text).ok()),
    ) else {
        return Ok(Err(answer));
    };
    let line_count = answer["decompilation"]["line_count"].as_u64().unwrap_or(0) as usize;
    let mut identifiers = BTreeSet::new();
    let mut at = 0;
    while at < line_count.min(MAX_CHECKED_LINES) {
        let page = decomp_store::read_decompilation_page(
            session.root,
            session.binary_id,
            entry,
            artifact,
            at,
            decomp_store::MAX_DECOMPILATION_PAGE_LINES,
        )?;
        if page.lines.is_empty() {
            break;
        }
        at += page.lines.len();
        for line in &page.lines {
            for token in &line.tokens {
                if matches!(token.kind, TokenKind::Local | TokenKind::Param) {
                    let start = token.start as usize;
                    if let Some(text) = line.text.get(start..start + usize::from(token.len)) {
                        identifiers.insert(text.to_owned());
                    }
                }
            }
        }
    }
    Ok(Ok(Pseudocode {
        entry,
        artifact: artifact.to_owned(),
        identifiers,
    }))
}

fn check_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= annotations::MAX_NAME_BYTES
            && name
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
        "a name is 1 to {} bytes of letters, digits and _, not starting with a digit",
        annotations::MAX_NAME_BYTES
    );
    Ok(())
}

/// Apply a signature, a variable type or a global type.
pub fn apply(session: &Session<'_>, request: &Apply, writer: &Writer) -> Result<Value> {
    let address = parse_address(&request.address)?;
    let chosen = usize::from(request.signature.is_some())
        + usize::from(request.variable.is_some())
        + usize::from(request.global);
    ensure!(
        chosen == 1,
        "give exactly one of signature, variable (with type) or global (with type)"
    );
    if let Some(name) = &request.name {
        check_name(name)?;
    }
    let target = match target(session)? {
        Ok(target) => target,
        Err(answer) => return Ok(answer),
    };
    let set = load(session.root, session.binary_id)?;
    let resolvers = Resolvers::new(&set, &target.abi, target.platform);
    let parse_type = |text: &str| -> Result<std::result::Result<Ty, Value>> {
        match c::parse_type(text, &target.abi, &resolvers) {
            Ok(ty) => Ok(Ok(ty)),
            Err(diagnostic) => Ok(Err(json!({
                "status": "rejected",
                "binary_id": session.binary_id,
                "errors": [{"column": diagnostic.column, "message": diagnostic.message}],
                "message": "Nothing was stored.",
            }))),
        }
    };
    let (kind, key, value, shown) = if let Some(text) = &request.signature {
        let (name, signature) = match c::parse_prototype(text, &target.abi, &resolvers) {
            Ok(parsed) => parsed,
            Err(diagnostic) => {
                return Ok(json!({
                    "status": "rejected",
                    "binary_id": session.binary_id,
                    "errors": [{"column": diagnostic.column, "message": diagnostic.message}],
                    "message": "Nothing was stored. A signature is one C prototype, as int parse(struct conn *c, int n).",
                }));
            }
        };
        let entry = match pseudocode(session, address)? {
            Ok(code) => code.entry,
            Err(answer) if answer["status"] == "preparing" => return Ok(answer),
            Err(_) => address,
        };
        let mut value = store::signature_to_json(Some(&name), &signature, store::DECLARED);
        let used = used_types(&signature);
        value["abi"] = json!(target.abi.name);
        let shown = json!({
            "address": onecall::hex(entry),
            "decl": c::render_signature(&name, &signature),
            "parameters": signature.params.iter().map(|(name, ty)| {
                json!({"name": name, "type": c::render(ty, ""), "size": layout::size_align(ty, &target.abi, &resolvers).map(|s| s.0)})
            }).collect::<Vec<_>>(),
            "types": used.iter().map(|(kind, name)| json!({
                "name": format!("{} {name}", kind.keyword()),
                "source": resolvers.source(*kind, name).unwrap_or_else(|| "undefined".to_owned()),
            })).collect::<Vec<_>>(),
            "registers": store::argument_registers(&target.abi),
        });
        (store::SIGNATURE, address_key(entry), value, shown)
    } else if let Some(variable) = &request.variable {
        let Some(text) = &request.type_text else {
            bail!("a variable needs type, as \"struct conn *\"");
        };
        let ty = match parse_type(text)? {
            Ok(ty) => ty,
            Err(answer) => return Ok(answer),
        };
        let code = match pseudocode(session, address)? {
            Ok(code) => code,
            Err(answer) => return Ok(answer),
        };
        let stack_pointer = store::stack_pointer(&target.abi);
        let (variable, pin) = if let Some(offset) = store::stack_slot(variable, stack_pointer) {
            (store::slot_name(stack_pointer, offset), None)
        } else {
            if !code.identifiers.contains(variable) {
                let known: Vec<&String> = code.identifiers.iter().take(64).collect();
                return Ok(json!({
                    "status": "rejected",
                    "binary_id": session.binary_id,
                    "errors": [{"message": format!(
                        "{variable} is not a parameter or local of the pseudocode at {}; it has {known:?}, or give a stack slot as {stack_pointer}-0x20",
                        onecall::hex(code.entry)
                    )}],
                }));
            }
            (variable.clone(), Some(code.artifact.clone()))
        };
        let mut value = json!({
            "source": store::DECLARED,
            "type": store::ty_to_json(&ty),
            "c": c::render(&ty, ""),
        });
        if let Some(pin) = &pin {
            value["pin"] = json!(pin);
        }
        if let Some(name) = &request.name {
            value["name"] = json!(name);
        }
        let shown = json!({
            "function": onecall::hex(code.entry),
            "variable": variable,
            "type": c::render(&ty, ""),
            "size": layout::size_align(&ty, &target.abi, &resolvers).map(|s| s.0),
            "pin": pin,
        });
        (
            store::VARIABLE,
            store::variable_key(code.entry, &variable),
            value,
            shown,
        )
    } else {
        let Some(text) = &request.type_text else {
            bail!("a global needs type, as \"struct conn\"");
        };
        let ty = match parse_type(text)? {
            Ok(ty) => ty,
            Err(answer) => return Ok(answer),
        };
        let Some((size, _)) = layout::size_align(&ty, &target.abi, &resolvers) else {
            return Ok(json!({
                "status": "rejected",
                "binary_id": session.binary_id,
                "errors": [{"message": "the type has no size (void, a function or an incomplete struct); define it first"}],
            }));
        };
        let mut value = json!({
            "source": store::DECLARED,
            "type": store::ty_to_json(&ty),
            "c": c::render(&ty, ""),
            "size": size,
        });
        if let Some(name) = &request.name {
            value["name"] = json!(name);
        }
        let shown = json!({
            "address": onecall::hex(address),
            "type": c::render(&ty, request.name.as_deref().unwrap_or("")),
            "size": size,
        });
        (store::GLOBAL, address_key(address), value, shown)
    };
    let edits = [Edit::set(kind, key.clone(), value), config_edit(&target)];
    let applied = annotations::apply(session.root, session.binary_id, &edits, &options(writer))?;
    let (status, revision) = applied_status(&applied);
    let mut answer = json!({
        "status": status,
        "binary_id": session.binary_id,
        "revision": revision,
        "kind": short_kind(kind),
        "key": key,
        "applied": shown,
        "abi": target.abi.name,
    });
    if status == "rejected" || status == "conflict" {
        answer["errors"] = applied_errors(&applied);
    } else {
        answer["next"] = json!(
            "decompile now shows the applied type where it matches exactly (types applied, marked with their source); pass types false for the text without types."
        );
    }
    Ok(answer)
}

fn used_types(signature: &Signature) -> Vec<(DefKind, String)> {
    fn walk(ty: &Ty, out: &mut Vec<(DefKind, String)>, depth: usize) {
        if depth > 16 || out.len() > 32 {
            return;
        }
        match ty {
            Ty::Named { kind, name } => {
                if !out.iter().any(|(k, n)| k == kind && n == name) {
                    out.push((*kind, name.clone()));
                }
            }
            Ty::Pointer { to, .. } => walk(to, out, depth + 1),
            Ty::Array { of, .. } => walk(of, out, depth + 1),
            Ty::Qualified { ty, .. } => walk(ty, out, depth + 1),
            Ty::Function(signature) => {
                walk(&signature.ret(), out, depth + 1);
                for (_, ty) in &signature.params {
                    walk(ty, out, depth + 1);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(&signature.ret(), &mut out, 0);
    for (_, ty) in &signature.params {
        walk(ty, &mut out, 0);
    }
    out
}

/// What a `remove_types` call removes.
#[derive(Debug, Clone, Default)]
pub struct Remove {
    /// struct, union, enum, typedef with `name`; signature, variable,
    /// global with `address`.
    pub kind: Option<String>,
    pub name: Option<String>,
    pub address: Option<String>,
    pub variable: Option<String>,
    /// Every entry imported from this debug file (its SHA-256).
    pub debug_file: Option<String>,
    /// Every entry imported from any debug file.
    pub all_debug_info: bool,
}

/// Entries removed by one call at most.
const MAX_REMOVE: usize = 1_000_000;

pub fn remove(session: &Session<'_>, request: &Remove, writer: &Writer) -> Result<Value> {
    let set = load(session.root, session.binary_id)?;
    let mut edits = Vec::new();
    if request.all_debug_info || request.debug_file.is_some() {
        for kind in store::KINDS {
            if kind == store::CONFIG {
                continue;
            }
            for (key, entry) in set.kind(kind) {
                let from_debug = if kind == store::DEBUG_FILE {
                    request.debug_file.as_deref().is_none_or(|file| file == key)
                } else {
                    entry.value["source"] == store::DEBUG_INFO
                        && request.debug_file.as_deref().is_none_or(|file| {
                            entry.value["debug_file"].as_str() == Some(store::debug_ref(file))
                                || entry.value["debug_file"] == file
                        })
                };
                if from_debug && edits.len() < MAX_REMOVE {
                    edits.push(Edit::remove(kind, key));
                }
            }
        }
    } else {
        let kind = listing_kind(request.kind.as_deref().ok_or_else(|| {
            anyhow::anyhow!("give kind with name or address, or debug_file, or all_debug_info")
        })?)?;
        let key = if store::def_kind_of(kind).is_some() || kind == store::DEBUG_FILE {
            request
                .name
                .clone()
                .ok_or_else(|| anyhow::anyhow!("{} needs name", short_kind(kind)))?
        } else {
            let address = parse_address(
                request
                    .address
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} needs address", short_kind(kind)))?,
            )?;
            match (kind, &request.variable) {
                (store::VARIABLE, Some(variable)) => store::variable_key(address, variable),
                (store::VARIABLE, None) => bail!("variable needs address and variable"),
                _ => address_key(address),
            }
        };
        edits.push(Edit::remove(kind, key));
    }
    if edits.is_empty() {
        return Ok(json!({
            "status": "unchanged",
            "binary_id": session.binary_id,
            "revision": set.revision(),
            "removed": 0,
        }));
    }
    let count = edits.len();
    let applied = annotations::apply(session.root, session.binary_id, &edits, &options(writer))?;
    let (status, revision) = applied_status(&applied);
    let removed = match &applied {
        Applied::Applied { outcomes, .. } => outcomes
            .iter()
            .filter(|outcome| matches!(outcome, annotations::Outcome::Removed(_)))
            .count(),
        _ => 0,
    };
    let mut answer = json!({
        "status": status,
        "binary_id": session.binary_id,
        "revision": revision,
        "removed": removed,
        "requested": count,
        "note": "Removal is a new revision; the history keeps every earlier value.",
    });
    if status == "rejected" || status == "conflict" {
        answer["errors"] = applied_errors(&applied);
    }
    Ok(answer)
}

//! Read-time application of types to `decompile` answers.
//!
//! Stored pseudocode is never rewritten. When the binary's annotation set
//! holds types, each returned line is scanned with its tokens and gets a
//! list of edits (byte ranges of the stored text and their replacement),
//! which the annotation layer (`annotations::present`) merges with its own
//! token renames. Lines are never added or removed, so paging keeps its
//! meaning.
//!
//! What is applied, only on an exact match (anything else prints as before):
//!
//! - `*(T*)(p + 0xN)` and `*(T*)p`, where `p` has a known pointer type
//!   (an applied signature's parameter, an applied variable type, or an
//!   earlier access of this kind), becomes `p->field` (`p->a.b[2]`,
//!   `p[1].x`) when a member starts exactly at `N` with exactly
//!   `sizeof(T)` bytes;
//! - `*(T*)(rsp - 0xN)` (a stack slot relative to the stack pointer at
//!   entry) becomes the name of a local or parameter that debug info or an
//!   applied variable type places there with that size;
//! - `*(T*)0xADDR` and `*(T*)(0xADDR + 0xN)` inside a typed global becomes
//!   `g`, `g.field` or `g[i]`;
//! - a signature names the function's parameters (by the ABI's argument
//!   registers, as the pseudocode prints them) and replaces the header
//!   line with the declared prototype when the counts agree;
//! - a debug-info signature's name is shown for function tokens that have
//!   no annotated name;
//! - `p->field_N`, a field of a structure the struct-types layer inferred
//!   (`decompile::struct_types`), where `p` has a known pointer type, is
//!   shown as the known member at `N` on the same rule as `*(T*)(p + N)`,
//!   with the field's width from the definition the text prints above the
//!   function (`uint32_t field_10;`): known types come before inferred
//!   ones.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use serde_json::{Value, json};

use super::{
    builtin::Platform,
    c::{self, Resolver},
    layout::{self, PathStep},
    model::{Abi, DefKind, Encoding, Signature, Ty, TypeDef},
    store::{self, Resolvers},
};
use crate::{
    annotations::{self, AnnotationSet},
    decompile::{
        SourceLine,
        tokens::{EntityRef, TokenKind},
    },
};

/// One replacement of a byte range of a stored line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineEdit {
    pub start: usize,
    pub end: usize,
    pub text: String,
    pub kind: &'static str,
    /// The stored text replaced (for the reply's substitution list).
    pub was: String,
}

/// Substitutions listed one by one in a reply.
const MAX_LISTED: usize = 64;
/// Nested dereferences parsed in one expression.
const MAX_EXPR_DEPTH: usize = 16;
/// Globals indexed per set.
const MAX_GLOBALS: usize = 1_000_000;

const NOTE: &str = "Types were applied at read time: field names, parameter and local names \
                    and prototypes come from types and signatures a user or an agent declared \
                    or from a debug file the caller loaded (each listed with its source); zword \
                    did not infer them. Only exact matches are rewritten. Pass types false for \
                    the text without types.";

/// Added to the reply only when something shown has source `imported`, so
/// answers without imported types keep their bytes.
const IMPORTED_NOTE: &str = "Entries with source imported were stated by another tool's export (a Ghidra or IDA interchange file; origin names the format and the file's SHA-256) and read by interop_import. The export does not say whether a person typed a prototype or the other tool's analysis produced it. zword neither observed nor inferred these entries and did not check them against the code.";

/// Does the set hold anything this layer applies?
pub fn has_types(set: &AnnotationSet) -> bool {
    [
        store::SIGNATURE,
        store::VARIABLE,
        store::GLOBAL,
        store::STRUCT,
        store::UNION,
    ]
    .iter()
    .any(|kind| set.kind(kind).next().is_some())
}

/// Function names of saved signatures that match a query, as
/// `(entry, name, source)` in address order, at most `limit`.
pub fn signature_names(
    set: &AnnotationSet,
    text: &str,
    contains: bool,
    ignore_case: bool,
    limit: usize,
) -> Vec<(u64, String, String)> {
    let needle = if ignore_case {
        text.to_lowercase()
    } else {
        text.to_owned()
    };
    let mut found = Vec::new();
    for (key, entry) in set.kind(store::SIGNATURE) {
        let Some(name) = entry.value["name"].as_str() else {
            continue;
        };
        let matched = |candidate: &str| {
            let folded;
            let candidate = if ignore_case {
                folded = candidate.to_lowercase();
                folded.as_str()
            } else {
                candidate
            };
            if contains {
                candidate.contains(&needle)
            } else {
                candidate == needle
            }
        };
        if (matched(name) || entry.value["linkage_name"].as_str().is_some_and(matched))
            && let Some(address) = annotations::parse_address_key(key)
        {
            found.push((
                address,
                name.to_owned(),
                store::provenance(set, &entry.value).to_owned(),
            ));
        }
    }
    found.sort();
    found.truncate(limit);
    found
}

#[derive(Debug, Clone)]
struct Var {
    name: Option<String>,
    ty: Ty,
    source: String,
}

#[derive(Debug, Clone)]
struct GlobalEntry {
    name: Option<String>,
    ty: Ty,
    size: u64,
}

type GlobalIndex = BTreeMap<u64, GlobalEntry>;

/// Index of typed globals, kept with the (immutable) set it is built from.
fn globals(set: &AnnotationSet, abi: &Abi, resolver: &dyn Resolver) -> Arc<GlobalIndex> {
    set.memo("types.globals", || build_globals(set, abi, resolver))
}

fn build_globals(set: &AnnotationSet, abi: &Abi, resolver: &dyn Resolver) -> GlobalIndex {
    let mut index = GlobalIndex::new();
    for (key, entry) in set.kind(store::GLOBAL).take(MAX_GLOBALS) {
        let value = store::unpack(&entry.value);
        let (Some(address), Ok(ty)) = (
            annotations::parse_address_key(key),
            store::ty_from_json(&value["type"]),
        ) else {
            continue;
        };
        let Some((size, _)) = layout::size_align(&ty, abi, resolver) else {
            continue;
        };
        if size == 0 {
            continue;
        }
        index.insert(
            address,
            GlobalEntry {
                // A name of the debug file or of a caller: printed as code.
                name: entry.value["name"]
                    .as_str()
                    .map(|name| crate::ident::display(name).into_owned()),
                ty,
                size,
            },
        );
    }
    index
}

/// A function's signature and typed variables as [`apply`] reads them
/// from the set.
struct Loaded {
    signature: Option<(Option<String>, Signature, String)>,
    vars: HashMap<String, Var>,
    slots: BTreeMap<i64, Var>,
}

/// What a page of one function shows of the types.
pub struct Applied {
    /// One list of edits per line, sorted, not overlapping.
    pub edits: Vec<Vec<LineEdit>>,
    /// The reply's `types` object.
    pub summary: Value,
}

struct Context<'a> {
    set: &'a AnnotationSet,
    abi: Abi,
    resolvers: Resolvers<'a>,
    entry: u64,
    artifact: &'a str,
    stack_pointer: &'static str,
    vars: HashMap<String, Var>,
    slots: BTreeMap<i64, Var>,
    globals: Arc<GlobalIndex>,
    used_types: BTreeMap<String, String>,
    /// The set names a variable of this function.
    variable_names: bool,
    /// Member lookups given up at the layout step budget on this page.
    member_lookups_cut: usize,
    /// The bytes of each field the struct-types layer's definitions name
    /// (`field_10`); `None` when two structures give one name two widths.
    struct_fields: HashMap<String, Option<u64>>,
    /// The bytes of the frame slots and globals the inferred-types layer
    /// names, from their declarations on the page (`named_widths`).
    named_widths: HashMap<String, u64>,
}

/// The fields of the structures the struct-types layer defines above a
/// function (`struct s_<entry>_<n> {` ... `uint32_t field_10;` ... `};`),
/// with their bytes; a name two definitions give two widths is `None`.
fn struct_fields<'l>(lines: impl Iterator<Item = &'l str>) -> HashMap<String, Option<u64>> {
    let mut fields: HashMap<String, Option<u64>> = HashMap::new();
    let mut inside = false;
    for line in lines {
        if line.starts_with("struct s_") && line.ends_with(" {") {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        if line == "};" {
            inside = false;
            continue;
        }
        let Some(rest) = line.trim().strip_suffix(';') else {
            continue;
        };
        let Some((ty, name)) = rest.rsplit_once(' ') else {
            continue;
        };
        // A pointer to another structure (`struct s_1000_2 *field_8`).
        let (ty, name) = match name.strip_prefix('*') {
            Some(name) => ("pointer", name),
            None => (ty, name),
        };
        let bytes = match ty {
            "uint8_t" => 1,
            "uint16_t" => 2,
            "uint32_t" => 4,
            "uint64_t" | "pointer" => 8,
            _ => continue,
        };
        if !name.starts_with("field_") {
            continue;
        }
        fields
            .entry(name.to_owned())
            .and_modify(|known| {
                if *known != Some(bytes) {
                    *known = None;
                }
            })
            .or_insert(Some(bytes));
    }
    fields
}

/// The bytes of each frame slot and global the inferred-types layer names
/// (`local_<hex>`, `local_<hex>_<bits>`, `g_<hex>`), read from their
/// declarations: `uint32_t local_24, local_c;`, `extern uint64_t g_6b4f0;`,
/// or a pointer on a line of its own (`const char *local_30;`). A name two
/// declarations give two widths has none.
fn named_widths<'l>(
    lines: impl Iterator<Item = &'l str>,
    pointer_size: u64,
) -> HashMap<String, u64> {
    let named = |name: &str| {
        let hex =
            |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit());
        match name.strip_prefix("local_") {
            Some(rest) => match rest.split_once('_') {
                Some((offset, bits)) => {
                    hex(offset) && !bits.is_empty() && bits.bytes().all(|b| b.is_ascii_digit())
                }
                None => hex(rest),
            },
            None => name.strip_prefix("g_").is_some_and(hex),
        }
    };
    let mut widths: HashMap<String, Option<u64>> = HashMap::new();
    for line in lines {
        let Some(declaration) = line.trim().strip_suffix(';') else {
            continue;
        };
        let declaration = declaration.strip_prefix("extern ").unwrap_or(declaration);
        let (bytes, names): (u64, Vec<&str>) = match declaration.split_once(' ') {
            Some(("uint8_t", names)) => (1, names.split(", ").collect()),
            Some(("uint16_t", names)) => (2, names.split(", ").collect()),
            Some(("uint32_t", names)) => (4, names.split(", ").collect()),
            Some(("uint64_t", names)) => (8, names.split(", ").collect()),
            _ => match declaration.rsplit_once(" *") {
                Some((_, name)) if !name.contains([' ', ',', '*']) => (pointer_size, vec![name]),
                _ => continue,
            },
        };
        for name in names {
            if !named(name) {
                continue;
            }
            widths
                .entry(name.to_owned())
                .and_modify(|known| {
                    if *known != Some(bytes) {
                        *known = None;
                    }
                })
                .or_insert(Some(bytes));
        }
    }
    widths
        .into_iter()
        .filter_map(|(name, bytes)| Some((name, bytes?)))
        .collect()
}

/// The edits for `lines` (stored lines of the function at `entry`, from
/// decompilation `artifact`). None when the set holds no types.
/// `definitions` are the stored lines before `lines` that define the
/// struct-types layer's structures, when the page starts after them.
pub fn apply(
    set: &AnnotationSet,
    binary_id: &str,
    entry: u64,
    artifact: &str,
    lines: &[SourceLine],
    definitions: &[SourceLine],
) -> Option<Applied> {
    if !has_types(set) {
        return None;
    }
    let (abi, platform) = store::config_of(set).unwrap_or((Abi::SYSV_X86_64, Platform::Posix));
    let resolvers = Resolvers::new(set, &abi, platform);
    let _ = binary_id;
    let globals = globals(set, &abi, &resolvers);
    let pointer_size = u64::from(abi.pointer_size);
    let mut context = Context {
        set,
        abi,
        resolvers,
        entry,
        artifact,
        stack_pointer: store::stack_pointer(&abi),
        vars: HashMap::new(),
        slots: BTreeMap::new(),
        globals,
        used_types: BTreeMap::new(),
        variable_names: set
            .prefixed(annotations::VARIABLE_NAME, &format!("0x{entry:x}/"))
            .next()
            .is_some(),
        member_lookups_cut: 0,
        struct_fields: struct_fields(
            definitions
                .iter()
                .chain(lines)
                .map(|line| line.text.as_str()),
        ),
        named_widths: named_widths(lines.iter().map(|line| line.text.as_str()), pointer_size),
    };
    // The function's signature and typed variables, read once per set
    // revision and decompilation artifact.
    // (The set is immutable: what it says of a function is kept with it.)
    let loaded = set.memo(&format!("types.loaded/{entry:x}/{artifact}"), || {
        let signature = context.load_signature();
        context.load_variables();
        Loaded {
            signature,
            vars: std::mem::take(&mut context.vars),
            slots: std::mem::take(&mut context.slots),
        }
    });
    context.vars = loaded.vars.clone();
    context.slots = loaded.slots.clone();
    let signature = loaded.signature.clone();
    let mut edits = Vec::with_capacity(lines.len());
    let mut header_done = false;
    for line in lines {
        let mut line_edits = Vec::new();
        if !header_done
            && let Some((name, sig, _)) = &signature
            && let Some(edit) = context.header(line, name.as_deref(), sig)
        {
            header_done = true;
            line_edits.push(edit);
        } else {
            context.line(line, &mut line_edits);
        }
        edits.push(line_edits);
    }
    let mut substitutions = Vec::new();
    let mut count = 0;
    let mut seen = std::collections::BTreeSet::new();
    for edit in edits.iter().flatten() {
        count += 1;
        if substitutions.len() < MAX_LISTED && seen.insert((edit.text.clone(), edit.was.clone())) {
            substitutions.push(json!({"shown": edit.text, "was": edit.was, "kind": edit.kind}));
        }
    }
    let mut summary = json!({
        "applied": true,
        "revision": set.revision(),
        "abi": abi.name,
        "substitution_count": count,
        "substitutions": substitutions,
        "note": NOTE,
    });
    let mut imported = false;
    if let Some((name, sig, source)) = &signature {
        summary["signature"] = json!({
            "decl": c::render_signature(name.as_deref().unwrap_or("f"), sig),
            "source": source,
        });
        if source == store::IMPORTED {
            imported = true;
            // The header is rewritten only when the pseudocode has the
            // signature's parameter count.
            summary["signature"]["header_rewritten"] = json!(header_done);
            if let Some(entry) = set.get(store::SIGNATURE, &annotations::address_key(entry)) {
                for key in ["from", "origin"] {
                    if !entry.value[key].is_null() {
                        summary["signature"][key] = entry.value[key].clone();
                    }
                }
            }
        }
    }
    imported |= context
        .used_types
        .values()
        .any(|source| source == store::IMPORTED);
    if !context.used_types.is_empty() {
        summary["types_used"] = json!(
            context
                .used_types
                .iter()
                .map(|(name, source)| json!({"name": name, "source": source}))
                .collect::<Vec<_>>()
        );
    }
    let sources: std::collections::BTreeSet<&str> = context
        .vars
        .values()
        .chain(context.slots.values())
        .map(|var| var.source.as_str())
        .collect();
    imported |= sources.contains(store::IMPORTED);
    if !sources.is_empty() {
        summary["variable_sources"] = json!(sources);
    }
    if imported {
        summary["imported_note"] = json!(IMPORTED_NOTE);
    }
    // Present only when it happened, so replies for ordinary types are
    // unchanged.
    if context.member_lookups_cut > 0 {
        summary["member_lookups_unresolved"] = json!({
            "count": context.member_lookups_cut,
            "reason": format!(
                "a type's members overlap too much to search within {} members a lookup; \
                 those accesses are printed as offsets, which does not mean no member is there",
                layout::MAX_MEMBER_STEPS
            ),
        });
    }
    Some(Applied { edits, summary })
}

/// Integer, pointer or enum: passed in an integer argument register.
fn integer_class(ty: &Ty, abi: &Abi, resolver: &dyn Resolver, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    match ty {
        Ty::Base { encoding, size, .. } => *encoding != Encoding::Float && *size <= 8,
        Ty::Pointer { .. } => true,
        Ty::Qualified { ty, .. } => integer_class(ty, abi, resolver, depth + 1),
        Ty::Named {
            kind: DefKind::Enum,
            ..
        } => true,
        Ty::Named {
            kind: DefKind::Typedef,
            name,
        } => resolver
            .lookup(DefKind::Typedef, name)
            .and_then(|def| def.target)
            .is_some_and(|target| integer_class(&target, abi, resolver, depth + 1)),
        _ => false,
    }
}

impl Context<'_> {
    fn load_signature(&mut self) -> Option<(Option<String>, Signature, String)> {
        let entry = self
            .set
            .get(store::SIGNATURE, &annotations::address_key(self.entry))?;
        let value = store::unpack(&entry.value);
        let signature = store::signature_from_json(&value).ok()?;
        let source = store::provenance(self.set, &entry.value).to_owned();
        let name = entry.value["name"].as_str().map(str::to_owned);
        // Parameters by argument register.
        let registers = store::argument_registers(&self.abi);
        let positional = self.abi.name.starts_with("win64") && !self.abi.name.contains("arm");
        let mut next = 0;
        for (index, (param, ty)) in signature.params.iter().enumerate() {
            let integer = integer_class(ty, &self.abi, &self.resolvers, 0);
            let slot = if positional { index } else { next };
            if !integer {
                if positional {
                    continue;
                }
                let floating = matches!(
                    ty,
                    Ty::Base {
                        encoding: Encoding::Float,
                        ..
                    }
                );
                if floating {
                    continue;
                }
                // A struct passed by value: later positions are unknown.
                break;
            }
            next += 1;
            let Some(register) = registers.get(slot) else {
                break;
            };
            self.vars.insert(
                (*register).to_owned(),
                Var {
                    name: (!param.is_empty()).then(|| param.clone()),
                    ty: ty.clone(),
                    source: source.clone(),
                },
            );
        }
        // Frame slots a debug file names.
        for slot in value["slots"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
            let (Some(offset), Some(name), Ok(ty)) = (
                slot["offset"].as_i64(),
                slot["name"].as_str(),
                store::ty_from_json(&slot["type"]),
            ) else {
                continue;
            };
            self.slots.insert(
                offset,
                Var {
                    name: Some(name.to_owned()),
                    ty,
                    source: source.clone(),
                },
            );
        }
        Some((name, signature, source))
    }

    fn load_variables(&mut self) {
        let prefix = format!("0x{:x}/", self.entry);
        for (key, entry) in self.set.prefixed(store::VARIABLE, &prefix) {
            if let Some(pin) = entry.value["pin"].as_str()
                && pin != self.artifact
            {
                continue;
            }
            let Ok(ty) = store::ty_from_json(&entry.value["type"]) else {
                continue;
            };
            let variable = &key[prefix.len()..];
            let var = Var {
                // Printed as code in place of an identifier: see crate::ident.
                name: entry.value["name"]
                    .as_str()
                    .map(|name| crate::ident::display(name).into_owned()),
                ty,
                source: store::provenance(self.set, &entry.value).to_owned(),
            };
            if let Some(offset) = store::stack_slot(variable, self.stack_pointer) {
                self.slots.insert(offset, var);
            } else {
                self.vars.insert(variable.to_owned(), var);
            }
        }
    }

    /// The name shown for an identifier: an annotated variable name, else
    /// a typed variable's name, else the identifier.
    fn display(&self, ident: &str) -> String {
        if self.variable_names
            && let Some(name) = self
                .set
                .get(
                    annotations::VARIABLE_NAME,
                    &annotations::variable_key(self.entry, ident),
                )
                .filter(|entry| {
                    entry.value["pin"]
                        .as_str()
                        .is_none_or(|pin| pin == self.artifact)
                })
                .and_then(|entry| entry.value["name"].as_str())
        {
            return crate::ident::display(name).into_owned();
        }
        self.vars
            .get(ident)
            .and_then(|var| var.name.clone())
            .unwrap_or_else(|| ident.to_owned())
    }

    fn function_name(&self, address: u64) -> Option<String> {
        if self.set.function_name(address).is_some() {
            return None;
        }
        // Names of saved signatures by entry, kept with the set.
        let names = self.set.memo("types.signature_names", || {
            self.set
                .kind(store::SIGNATURE)
                .filter_map(|(key, entry)| {
                    let address = annotations::parse_address_key(key)?;
                    (annotations::address_key(address) == key)
                        .then(|| Some((address, entry.value["name"].as_str()?.to_owned())))
                        .flatten()
                })
                .collect::<HashMap<u64, String>>()
        });
        // Replaces a call-site token: one identifier, never other code.
        names
            .get(&address)
            .map(|name| crate::ident::display(name).into_owned())
    }

    fn note_type(&mut self, ty: &Ty) {
        let mut ty = ty;
        for _ in 0..8 {
            match ty {
                Ty::Pointer { to, .. } => ty = to,
                Ty::Qualified { ty: inner, .. } => ty = inner,
                Ty::Array { of, .. } => ty = of,
                _ => break,
            }
        }
        if let Ty::Named { kind, name } = ty
            && self.used_types.len() < MAX_LISTED
        {
            let source = self
                .resolvers
                .source(*kind, name)
                .unwrap_or_else(|| "undefined".to_owned());
            self.used_types
                .insert(format!("{} {name}", kind.keyword()), source);
        }
    }

    /// The prototype in place of the header line, when its parameter count
    /// agrees with the signature's.
    fn header(
        &mut self,
        line: &SourceLine,
        name: Option<&str>,
        sig: &Signature,
    ) -> Option<LineEdit> {
        let function = line.tokens.iter().find(|token| {
            token.kind == TokenKind::Function
                && token.entity
                    == Some(EntityRef::Address {
                        address: self.entry,
                    })
        })?;
        let params = line
            .tokens
            .iter()
            .filter(|token| token.kind == TokenKind::Param)
            .count();
        let end = line.text.rfind(") {").map(|at| at + 1)?;
        if line.text.trim_start().starts_with("//") || (function.start as usize) > end {
            return None;
        }
        if params != sig.params.len() && !(params == 0 && sig.params.is_empty()) {
            return None;
        }
        let original = line
            .text
            .get(function.start as usize..function.start as usize + usize::from(function.len))?;
        let shown = self
            .set
            .function_name(self.entry)
            .or(name)
            .map(|name| crate::ident::display(name).into_owned())
            .unwrap_or_else(|| original.to_owned());
        // Parameter names as the body shows them.
        let mut shown_sig = sig.clone();
        let registers = store::argument_registers(&self.abi);
        for (index, (param, _)) in shown_sig.params.iter_mut().enumerate() {
            if let Some(register) = registers.get(index)
                && self
                    .vars
                    .get(*register)
                    .is_some_and(|var| var.name.as_deref() == Some(param.as_str()))
            {
                *param = self.display(register);
            }
        }
        for (_, ty) in &sig.params {
            self.note_type(ty);
        }
        // Every name in the prototype is printed as code.
        let shown_sig = safe_signature(&shown_sig);
        let start = line.text.len() - line.text.trim_start().len();
        Some(LineEdit {
            start,
            end,
            text: c::render_signature(&shown, &shown_sig),
            kind: "signature",
            was: line.text[start..end].to_owned(),
        })
    }

    fn line(&mut self, line: &SourceLine, edits: &mut Vec<LineEdit>) {
        let text = line.text.as_str();
        let mut tokens: Vec<_> = line.tokens.iter().collect();
        tokens.sort_by_key(|token| token.start);
        let mut covered = 0usize;
        for (index, token) in tokens.iter().enumerate() {
            let start = token.start as usize;
            if start < covered {
                continue;
            }
            let Some(original) = text.get(start..start + usize::from(token.len)) else {
                continue;
            };
            // A field of an inferred structure through a typed pointer.
            if matches!(token.kind, TokenKind::Param | TokenKind::Local)
                && let Some(edit) = self.inferred_field(text, &tokens, index)
            {
                covered = edit.end;
                edits.push(edit);
                continue;
            }
            // A frame slot or a global the inferred-types layer names.
            if matches!(token.kind, TokenKind::Local | TokenKind::Global)
                && let Some(edit) = self.named_place(original, start, token.kind)
            {
                covered = edit.end;
                edits.push(edit);
                continue;
            }
            if token.kind == TokenKind::Operator && original.starts_with("*(") {
                // Nothing typed: no access can be rewritten.
                if self.vars.is_empty() && self.slots.is_empty() && self.globals.is_empty() {
                    continue;
                }
                if let Some((end, node)) = Parser::new(text, start).deref(0)
                    && let Some(value) = self.eval(&node, 0)
                    && value.rewritten
                {
                    edits.push(LineEdit {
                        start,
                        end,
                        text: value.text,
                        kind: value.kind,
                        was: text[start..end].to_owned(),
                    });
                    covered = end;
                }
                continue;
            }
            match (token.kind, token.entity) {
                // Only a typed variable gets a name here.
                (TokenKind::Param | TokenKind::Local, _) if self.vars.contains_key(original) => {
                    let shown = self.display(original);
                    if shown != original
                        && self
                            .vars
                            .get(original)
                            .is_some_and(|var| var.name.is_some())
                        && self
                            .set
                            .get(
                                annotations::VARIABLE_NAME,
                                &annotations::variable_key(self.entry, original),
                            )
                            .is_none()
                    {
                        edits.push(LineEdit {
                            start,
                            end: start + original.len(),
                            text: shown,
                            kind: "parameter",
                            was: original.to_owned(),
                        });
                    }
                }
                (TokenKind::Function | TokenKind::Import, Some(EntityRef::Address { address })) => {
                    if let Some(name) = self.function_name(address)
                        && name != original
                    {
                        edits.push(LineEdit {
                            start,
                            end: start + original.len(),
                            text: name,
                            kind: "function_name",
                            was: original.to_owned(),
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

impl Context<'_> {
    /// `local_<hex>`, `&local_<hex>` or `g_<hex>`: a frame slot or a global
    /// the inferred-types layer names in place of `*(T*)(rsp - 0xN)` or
    /// `*(T*)0xADDR`, rewritten on the same rule as that access when its
    /// declaration on the page gives its width: the local or parameter
    /// placed at the slot with that size, the global (or its member)
    /// at the address with that size.
    fn named_place(&mut self, original: &str, start: usize, kind: TokenKind) -> Option<LineEdit> {
        let (taken, name) = match original.strip_prefix('&') {
            Some(name) => (true, name),
            None => (false, original),
        };
        let size = *self.named_widths.get(name)?;
        let (text, kind) = match kind {
            TokenKind::Local => {
                let hex = name.strip_prefix("local_")?;
                let hex = hex.split_once('_').map_or(hex, |(hex, _)| hex);
                let offset = i64::from_str_radix(hex, 16).ok()?.checked_neg()?;
                let var = self.slots.get(&offset)?.clone();
                if self.size_of(&var.ty) != Some(size) {
                    return None;
                }
                self.note_type(&var.ty);
                (var.name?, "local")
            }
            TokenKind::Global if !taken => {
                if self.globals.is_empty() {
                    return None;
                }
                let address = u64::from_str_radix(name.strip_prefix("g_")?, 16).ok()?;
                (self.global(address, size)?.0, "global")
            }
            _ => return None,
        };
        let text = if taken { format!("&{text}") } else { text };
        (text != original).then(|| LineEdit {
            start,
            end: start + original.len(),
            text,
            kind,
            was: original.to_owned(),
        })
    }

    /// `p->field_N` from `tokens[index]` on, where `p` has a known pointer
    /// type and `field_N` is a field of the struct-types layer whose width
    /// the definitions give: the known member at `N` of that size.
    fn inferred_field(
        &mut self,
        text: &str,
        tokens: &[&crate::decompile::tokens::Token],
        index: usize,
    ) -> Option<LineEdit> {
        let base = tokens[index];
        let start = base.start as usize;
        let arrow_at = start + usize::from(base.len);
        let ident = text.get(start..arrow_at)?;
        if self.struct_fields.is_empty() || !self.vars.contains_key(ident) {
            return None;
        }
        let (arrow, field) = (tokens.get(index + 1)?, tokens.get(index + 2)?);
        let field_at = arrow_at + 2;
        if arrow.kind != TokenKind::Operator
            || arrow.start as usize != arrow_at
            || text.get(arrow_at..field_at)? != "->"
            || field.kind != TokenKind::Field
            || field.start as usize != field_at
        {
            return None;
        }
        let end = field_at + usize::from(field.len);
        let name = text.get(field_at..end)?;
        let offset = i64::from_str_radix(name.strip_prefix("field_")?, 16).ok()?;
        let size = (*self.struct_fields.get(name)?)?;
        let ty = self.vars.get(ident)?.ty.clone();
        let pointee = match self.strip(&ty) {
            Ty::Pointer { to, .. } => *to,
            _ => return None,
        };
        let shown = self.display(ident);
        let base_text = if shown.contains(' ') {
            format!("({shown})")
        } else {
            shown
        };
        let (member, _) = self.member(&base_text, &pointee, offset, size)?;
        Some(LineEdit {
            start,
            end,
            text: member,
            kind: "field",
            was: text[start..end].to_owned(),
        })
    }
}

/// A parsed memory access.
#[derive(Debug)]
enum Node {
    Ident(String),
    Number(u64),
    Offset(Box<Node>, i64),
    Deref { size: u64, operand: Box<Node> },
}

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
}

fn cast_size(name: &str) -> Option<u64> {
    Some(match name {
        "int8_t" | "uint8_t" | "char" | "bool" => 1,
        "int16_t" | "uint16_t" => 2,
        "int32_t" | "uint32_t" | "float" => 4,
        "int64_t" | "uint64_t" | "double" => 8,
        "int128_t" | "uint128_t" => 16,
        _ => return None,
    })
}

impl<'a> Parser<'a> {
    fn new(text: &'a str, at: usize) -> Self {
        Self {
            text: text.as_bytes(),
            at,
        }
    }

    fn eat(&mut self, literal: &str) -> bool {
        if self.text[self.at.min(self.text.len())..].starts_with(literal.as_bytes()) {
            self.at += literal.len();
            true
        } else {
            false
        }
    }

    fn spaces(&mut self) {
        while self.text.get(self.at) == Some(&b' ') {
            self.at += 1;
        }
    }

    fn word(&mut self) -> Option<&'a str> {
        let start = self.at;
        while self
            .text
            .get(self.at)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            self.at += 1;
        }
        (self.at > start)
            .then(|| std::str::from_utf8(&self.text[start..self.at]).ok())
            .flatten()
    }

    /// `*(T*)operand`; returns the end offset and the node.
    fn deref(&mut self, depth: usize) -> Option<(usize, Node)> {
        if depth > MAX_EXPR_DEPTH || !self.eat("*(") {
            return None;
        }
        let size = cast_size(self.word()?)?;
        if !self.eat("*)") {
            return None;
        }
        let operand = self.operand(depth + 1)?;
        Some((
            self.at,
            Node::Deref {
                size,
                operand: Box::new(operand),
            },
        ))
    }

    fn atom(&mut self, depth: usize) -> Option<Node> {
        match self.text.get(self.at)? {
            b'*' => self.deref(depth).map(|(_, node)| node),
            // A constant address the constant-literal pass printed as the
            // named data it points at, with the address in a comment after
            // it (`&g_counter /* 0x4010 */`): the address, as printed
            // before that pass.
            b'&' => {
                self.at += 1;
                self.word()?;
                self.spaces();
                if !self.eat("/* 0x") {
                    return None;
                }
                let value = u64::from_str_radix(self.word()?, 16).ok()?;
                self.spaces();
                self.eat("*/").then_some(Node::Number(value))
            }
            b'0' if self.text.get(self.at + 1) == Some(&b'x') => {
                self.at += 2;
                let digits = self.word()?;
                u64::from_str_radix(digits, 16).ok().map(Node::Number)
            }
            byte if byte.is_ascii_alphabetic() || *byte == b'_' => {
                let word = self.word()?;
                // A call or an index is not a plain operand.
                if matches!(self.text.get(self.at), Some(b'(' | b'[')) {
                    return None;
                }
                Some(Node::Ident(word.to_owned()))
            }
            byte if byte.is_ascii_digit() => {
                let digits = self.word()?;
                digits.parse().ok().map(Node::Number)
            }
            _ => None,
        }
    }

    fn operand(&mut self, depth: usize) -> Option<Node> {
        if !self.eat("(") {
            return self.atom(depth);
        }
        let base = self.atom(depth)?;
        self.spaces();
        let node = if self.eat(")") {
            return Some(base);
        } else if self.eat("+") || self.text.get(self.at) == Some(&b'-') {
            let negative = self.eat("-");
            self.spaces();
            let Node::Number(value) = self.atom(depth)? else {
                return None;
            };
            let value = i64::try_from(value).ok()?;
            Node::Offset(Box::new(base), if negative { -value } else { value })
        } else {
            return None;
        };
        self.spaces();
        self.eat(")").then_some(node)
    }
}

/// The value of a node: its text, its type when known, and whether this
/// layer changed it.
struct Shown {
    text: String,
    ty: Option<Ty>,
    rewritten: bool,
    kind: &'static str,
    /// The node is an address (a number), not a value.
    address: Option<u64>,
}

/// A signature with every name a debug file or a caller chose (parameter,
/// type and base-type names, calling convention) made printable as code
/// (see [`crate::ident`]).
pub(crate) fn safe_signature(sig: &Signature) -> Signature {
    fn base_name(name: &str) -> String {
        // `unsigned long long`: words of letters, digits and _, one space.
        let words = !name.is_empty()
            && !name.starts_with(' ')
            && !name.ends_with(' ')
            && !name.contains("  ")
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b' ');
        if words {
            name.to_owned()
        } else {
            crate::ident::display(name).into_owned()
        }
    }
    fn safe_ty(ty: &Ty) -> Ty {
        match ty {
            Ty::Base {
                name,
                size,
                encoding,
            } => Ty::Base {
                name: base_name(name),
                size: *size,
                encoding: *encoding,
            },
            Ty::Named { kind, name } => Ty::Named {
                kind: *kind,
                name: crate::ident::display(name).into_owned(),
            },
            Ty::Pointer {
                to,
                size,
                reference,
            } => Ty::Pointer {
                to: Box::new(safe_ty(to)),
                size: *size,
                reference: *reference,
            },
            Ty::Array { of, count } => Ty::Array {
                of: Box::new(safe_ty(of)),
                count: *count,
            },
            Ty::Function(sig) => Ty::Function(Box::new(safe_signature(sig))),
            Ty::Qualified {
                ty,
                is_const,
                is_volatile,
            } => Ty::Qualified {
                ty: Box::new(safe_ty(ty)),
                is_const: *is_const,
                is_volatile: *is_volatile,
            },
            Ty::Unknown { reason, size } => Ty::Unknown {
                reason: crate::ident::display_text(reason).into_owned(),
                size: *size,
            },
            Ty::Void => Ty::Void,
        }
    }
    let mut safe = sig.clone();
    safe.ret = sig.ret.as_ref().map(safe_ty);
    for (name, ty) in &mut safe.params {
        if !name.is_empty() {
            *name = crate::ident::display(name).into_owned();
        }
        *ty = safe_ty(ty);
    }
    safe.calling_convention = sig
        .calling_convention
        .as_deref()
        .map(|convention| crate::ident::display(convention).into_owned());
    safe
}

fn path_text(base: &str, path: &[PathStep], arrow: bool) -> String {
    let mut out = base.to_owned();
    let mut first = true;
    for step in path {
        match step {
            PathStep::Field(name) => {
                out.push_str(if first && arrow { "->" } else { "." });
                // A member name of a type definition: one identifier.
                out.push_str(&crate::ident::display(name));
            }
            PathStep::Index(index) => {
                if first && arrow {
                    out = format!("{out}[0]");
                }
                out.push_str(&format!("[{index}]"));
            }
        }
        first = false;
    }
    out
}

impl Context<'_> {
    /// Follow typedefs and qualifiers to the type itself.
    fn strip(&self, ty: &Ty) -> Ty {
        let mut ty = ty.clone();
        for _ in 0..32 {
            ty = match ty {
                Ty::Qualified { ty, .. } => *ty,
                Ty::Named {
                    kind: DefKind::Typedef,
                    ref name,
                } => match self
                    .resolvers
                    .lookup(DefKind::Typedef, name)
                    .and_then(|def| def.target)
                {
                    Some(target) => target,
                    None => return ty,
                },
                other => return other,
            };
        }
        ty
    }

    fn aggregate(&self, ty: &Ty) -> Option<TypeDef> {
        match self.strip(ty) {
            Ty::Named {
                kind: kind @ (DefKind::Struct | DefKind::Union),
                name,
            } => self.resolvers.lookup(kind, &name),
            _ => None,
        }
    }

    fn size_of(&self, ty: &Ty) -> Option<u64> {
        layout::size_align(ty, &self.abi, &self.resolvers).map(|(size, _)| size)
    }

    /// `base` points to `pointee`: the member at `offset` of `size` bytes.
    fn member(&mut self, base: &str, pointee: &Ty, offset: i64, size: u64) -> Option<(String, Ty)> {
        let offset = u64::try_from(offset).ok()?;
        let element = self.size_of(pointee).filter(|size| *size > 0)?;
        let index = offset / element;
        let within = offset % element;
        self.note_type(pointee);
        let base = if index > 0 {
            format!("{base}[{index}]")
        } else {
            base.to_owned()
        };
        if let Some(def) = self.aggregate(pointee) {
            let (path, ty) = self.member_lookup(&def, within, size)?;
            if path.is_empty() {
                return (within == 0 && element == size).then(|| {
                    (
                        if index > 0 { base } else { format!("*{base}") },
                        pointee.clone(),
                    )
                });
            }
            return Some((path_text(&base, &path, index == 0), ty));
        }
        (within == 0 && element == size).then(|| {
            (
                if index > 0 { base } else { format!("*{base}") },
                pointee.clone(),
            )
        })
    }

    fn global(&mut self, address: u64, size: u64) -> Option<(String, Ty)> {
        let (&start, global) = self.globals.range(..=address).next_back()?;
        let offset = address - start;
        if offset >= global.size {
            return None;
        }
        let global = global.clone();
        let name = self
            .set
            .global_name(start)
            .map(str::to_owned)
            .or(global.name.clone())
            .unwrap_or_else(|| format!("g_{start:x}"));
        self.note_type(&global.ty);
        if offset == 0 && size == global.size {
            return Some((name, global.ty));
        }
        // The global as the only, unnamed member of a wrapper, so arrays,
        // structs and their nesting are searched alike (`g[2][4]`, `g.a.b`).
        let mut wrapper = TypeDef::new(DefKind::Struct, "");
        wrapper.size = Some(global.size);
        wrapper.fields.push(super::model::Field {
            name: String::new(),
            ty: global.ty.clone(),
            offset: 0,
            bits: None,
        });
        let (path, ty) = self.member_lookup(&wrapper, offset, size)?;
        (!path.is_empty()).then(|| (path_text(&name, &path, false), ty))
    }

    /// The member of `def` at `offset` with `size` bytes. A lookup given up
    /// because the type's members overlap too much to search
    /// ([`layout::MAX_MEMBER_STEPS`]) leaves the access as printed, like no
    /// member, and is counted so the reply says some accesses were not
    /// resolved rather than that they have no member.
    fn member_lookup(
        &mut self,
        def: &TypeDef,
        offset: u64,
        size: u64,
    ) -> Option<(Vec<layout::PathStep>, Ty)> {
        match layout::member_at_checked(def, offset, size, &self.abi, &self.resolvers) {
            Ok(found) => found,
            Err(layout::MemberLookupCut) => {
                self.member_lookups_cut += 1;
                None
            }
        }
    }

    fn eval(&mut self, node: &Node, depth: usize) -> Option<Shown> {
        if depth > MAX_EXPR_DEPTH {
            return None;
        }
        match node {
            Node::Ident(ident) => {
                let ty = self.vars.get(ident).map(|var| var.ty.clone());
                Some(Shown {
                    text: self.display(ident),
                    ty,
                    rewritten: false,
                    kind: "variable",
                    address: None,
                })
            }
            Node::Number(number) => Some(Shown {
                text: format!("0x{number:x}"),
                ty: None,
                rewritten: false,
                kind: "number",
                address: Some(*number),
            }),
            Node::Offset(..) => None,
            Node::Deref { size, operand } => {
                let (base, offset) = match operand.as_ref() {
                    Node::Offset(base, offset) => (base.as_ref(), *offset),
                    other => (other, 0),
                };
                // A stack slot.
                if let Node::Ident(ident) = base
                    && ident == self.stack_pointer
                {
                    let var = self.slots.get(&offset)?.clone();
                    if self.size_of(&var.ty) != Some(*size) {
                        return None;
                    }
                    self.note_type(&var.ty);
                    return Some(Shown {
                        text: var.name.clone()?,
                        ty: Some(var.ty),
                        rewritten: true,
                        kind: "local",
                        address: None,
                    });
                }
                // Only a typed variable or a typed global can be rewritten:
                // anything else is left as printed, without building its
                // text.
                match base {
                    Node::Ident(ident) if !self.vars.contains_key(ident) => return None,
                    Node::Number(_) if self.globals.is_empty() => return None,
                    _ => {}
                }
                let inner = self.eval(base, depth + 1)?;
                if let Some(address) = inner.address {
                    let address = address.checked_add_signed(offset)?;
                    let (text, ty) = self.global(address, *size)?;
                    return Some(Shown {
                        text,
                        ty: Some(ty),
                        rewritten: true,
                        kind: "global",
                        address: None,
                    });
                }
                let pointee = match self.strip(inner.ty.as_ref()?) {
                    Ty::Pointer { to, .. } => *to,
                    Ty::Array { of, .. } => *of,
                    _ => return None,
                };
                let base_text = if inner.text.contains(' ') {
                    format!("({})", inner.text)
                } else {
                    inner.text
                };
                let (text, ty) = self.member(&base_text, &pointee, offset, *size)?;
                Some(Shown {
                    text,
                    ty: Some(ty),
                    rewritten: true,
                    kind: "field",
                    address: None,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        annotations::{Entry, Source},
        decompile::{origin::Basis, tokens::Token},
        types::c::ParseOptions,
    };

    fn token(start: u32, len: u16, kind: TokenKind, entity: Option<EntityRef>) -> Token {
        Token {
            start,
            len,
            kind,
            origin: 0,
            basis: Basis::Derived,
            origin_truncated: false,
            entity,
            assumption: None,
        }
    }

    fn entry(value: Value) -> Entry {
        Entry {
            value,
            by: Source::Agent,
            author: None,
            time_ms: 0,
            revision: 1,
        }
    }

    /// Tokens as the native pipeline gives them for a simple line.
    fn line(text: &str) -> SourceLine {
        let mut tokens = Vec::new();
        let bytes = text.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            if text[at..].starts_with("*(")
                && let Some(end) = text[at..].find("*)")
            {
                tokens.push(token(
                    at as u32,
                    (end + 2) as u16,
                    TokenKind::Operator,
                    None,
                ));
                at += end + 2;
                continue;
            }
            if text[at..].starts_with("->") {
                tokens.push(token(at as u32, 2, TokenKind::Operator, None));
                at += 2;
                continue;
            }
            if bytes[at].is_ascii_alphabetic() {
                let start = at;
                while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                    at += 1;
                }
                let word = &text[start..at];
                let kind = if word.starts_with("sub_") {
                    TokenKind::Function
                } else if text[..start].ends_with("->") {
                    TokenKind::Field
                } else if ["rdi", "rsi", "rdx", "rcx"].contains(&word) {
                    TokenKind::Param
                } else if word == "rsp" {
                    TokenKind::Global
                } else {
                    TokenKind::Local
                };
                let entity = (kind == TokenKind::Function).then(|| EntityRef::Address {
                    address: u64::from_str_radix(&word[4..], 16).unwrap_or(0),
                });
                tokens.push(token(start as u32, (at - start) as u16, kind, entity));
                continue;
            }
            at += 1;
        }
        SourceLine {
            text: text.to_owned(),
            source: None,
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
            tokens,
        }
    }

    fn set() -> AnnotationSet {
        let abi = Abi::SYSV_X86_64;
        let parsed = c::parse(
            "struct inner { short a; short b[4]; };\
             struct conn { int fd; int state; struct conn *next; struct inner in; \
             unsigned flags : 3; long total; };",
            &abi,
            &c::NoTypes,
            ParseOptions::default(),
        )
        .unwrap();
        let mut set = AnnotationSet::default();
        let local = store::SetResolver::new(&set);
        let _ = &local;
        let values: Vec<(String, Value)> = parsed
            .types
            .iter()
            .map(|def| {
                (
                    def.name.clone(),
                    store::def_to_json(def, store::DECLARED, &abi, &c::NoTypes, None),
                )
            })
            .collect();
        for (name, value) in values {
            set.insert_for_tests(store::STRUCT, &name, entry(value));
        }
        let (name, sig) = c::parse_prototype(
            "long handle(struct conn *c, int n)",
            &abi,
            &crate::types::store::SetResolver::new(&set),
        )
        .unwrap();
        set.insert_for_tests(
            store::SIGNATURE,
            "0x1000",
            entry(store::signature_to_json(Some(&name), &sig, store::DECLARED)),
        );
        set.insert_for_tests(
            store::CONFIG,
            store::CONFIG_KEY,
            entry(store::config_value(&abi, Platform::Posix, "elf", "x86_64")),
        );
        let array = c::parse_type("struct conn [4]", &abi, &store::SetResolver::new(&set)).unwrap();
        set.insert_for_tests(
            store::GLOBAL,
            "0x5000",
            entry(
                json!({"source": "declared", "name": "g_conns", "type": store::ty_to_json(&array)}),
            ),
        );
        set.insert_for_tests(
            store::VARIABLE,
            "0x1000/rsp-0x20",
            entry(json!({"source": "debug_info", "name": "count", "type": store::ty_to_json(&Ty::Base{name: "int".into(), size: 4, encoding: Encoding::Signed})})),
        );
        set
    }

    fn shown(set: &AnnotationSet, text: &str) -> String {
        let lines = [line(text)];
        let applied = apply(set, &"a".repeat(64), 0x1000, &"b".repeat(64), &lines, &[]).unwrap();
        let mut out = String::new();
        let mut last = 0;
        for edit in &applied.edits[0] {
            out.push_str(&text[last..edit.start]);
            out.push_str(&edit.text);
            last = edit.end;
        }
        out.push_str(&text[last..]);
        out
    }

    #[test]
    fn exact_members_are_named_and_the_rest_is_left_alone() {
        let set = set();
        assert_eq!(
            shown(&set, "    v1 = *(uint32_t*)(rdi + 0x4);"),
            "    v1 = c->state;"
        );
        assert_eq!(shown(&set, "    v1 = *(uint32_t*)rdi;"), "    v1 = c->fd;");
        assert_eq!(
            shown(
                &set,
                "    v1 = *(uint32_t*)(*(uint64_t*)(rdi + 0x8) + 0x4);"
            ),
            "    v1 = c->next->state;"
        );
        assert_eq!(
            shown(&set, "    v1 = *(uint16_t*)(rdi + 0x14);"),
            "    v1 = c->in.b[1];"
        );
        // Inside a member, a size that differs, a bitfield: unchanged.
        assert_eq!(
            shown(&set, "    v1 = *(uint16_t*)(rdi + 0x5);"),
            "    v1 = *(uint16_t*)(c + 0x5);"
        );
        assert_eq!(
            shown(&set, "    v1 = *(uint64_t*)(rdi + 0x4);"),
            "    v1 = *(uint64_t*)(c + 0x4);"
        );
        assert_eq!(
            shown(&set, "    v1 = *(uint32_t*)(rdi + 0x20);"),
            "    v1 = *(uint32_t*)(c + 0x20);"
        );
        // An untyped register is left alone, a parameter is renamed.
        assert_eq!(
            shown(&set, "    v1 = *(uint32_t*)(rdx + 0x4) + rsi;"),
            "    v1 = *(uint32_t*)(rdx + 0x4) + n;"
        );
        // A typed global array and a stack slot.
        assert_eq!(
            shown(&set, "    *(uint64_t*)0x5058 = 1;"),
            "    g_conns[2].next = 1;"
        );
        assert_eq!(
            shown(&set, "    *(uint32_t*)(rsp - 0x20) = 1;"),
            "    count = 1;"
        );
        assert_eq!(
            shown(&set, "    *(uint64_t*)(rsp - 0x20) = 1;"),
            "    *(uint64_t*)(rsp - 0x20) = 1;"
        );
        // Index expressions are not guessed.
        assert_eq!(
            shown(&set, "    v1 = *(uint32_t*)(rdi + rsi * 8 + 0x4);"),
            "    v1 = *(uint32_t*)(c + n * 8 + 0x4);"
        );
    }

    /// The struct-types layer's fields through a pointer of a known type
    /// are shown as its members when the width agrees, from definitions on
    /// the page or before it.
    #[test]
    fn inferred_fields_through_a_known_pointer_are_its_members() {
        let set = set();
        let definitions: Vec<SourceLine> = [
            "struct s_1000_1 {",
            "    uint32_t field_0;",
            "    uint32_t field_4;",
            "    uint64_t field_8;",
            "    uint64_t field_10;",
            "    uint64_t field_20;",
            "};",
        ]
        .into_iter()
        .map(line)
        .collect();
        let shown_with = |text: &str| {
            let lines = [line(text)];
            let applied = apply(
                &set,
                &"a".repeat(64),
                0x1000,
                &"b".repeat(64),
                &lines,
                &definitions,
            )
            .unwrap();
            let mut out = String::new();
            let mut last = 0;
            for edit in &applied.edits[0] {
                out.push_str(&text[last..edit.start]);
                out.push_str(&edit.text);
                last = edit.end;
            }
            out.push_str(&text[last..]);
            out
        };
        assert_eq!(shown_with("    v1 = rdi->field_4;"), "    v1 = c->state;");
        assert_eq!(shown_with("    v1 = rdi->field_0;"), "    v1 = c->fd;");
        assert_eq!(shown_with("    rdi->field_8 = 0;"), "    c->next = 0;");
        assert_eq!(shown_with("    v1 = rdi->field_20;"), "    v1 = c->total;");
        // No member of 8 bytes at 0x10 (`in` is 10), or an untyped base:
        // unchanged but for the parameter's name.
        assert_eq!(
            shown_with("    v1 = rdi->field_10;"),
            "    v1 = c->field_10;"
        );
        assert_eq!(
            shown_with("    v1 = rdx->field_4;"),
            "    v1 = rdx->field_4;"
        );
        // Without the definitions the width is not known: unchanged.
        assert_eq!(
            shown(&set, "    v1 = rdi->field_4;"),
            "    v1 = c->field_4;"
        );
    }

    #[test]
    fn the_header_shows_the_prototype() {
        let set = set();
        let header = "uint64_t sub_1000(uint64_t rdi, uint64_t rsi) {";
        assert_eq!(shown(&set, header), "long handle(struct conn *c, int n) {");
        // A count that differs keeps the header and renames by register.
        let other = "uint64_t sub_1000(uint64_t rdi) {";
        assert_eq!(shown(&set, other), "uint64_t handle(uint64_t c) {");
    }

    #[test]
    fn hostile_lines_do_not_panic() {
        let set = set();
        for text in [
            "*(",
            "*(uint32_t*)",
            "*(uint32_t*)(",
            "*(uint32_t*)(rdi +",
            "*(uint32_t*)(rdi + 0x)",
            "*(uint32_t*)(rdi - 0xffffffffffffffff)",
            "*(uint32_t*)0xffffffffffffffff",
            "*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)*(uint32_t*)rdi",
        ] {
            let _ = shown(&set, text);
        }
    }
}

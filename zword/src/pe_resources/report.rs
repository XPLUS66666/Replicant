//! One bounded, paged reply for the CLI `resources` command (and the MCP
//! tool that wraps it).

use super::{
    DecodeOptions, Decoded, Limits, MuiCandidate, MuiCheck, PeSummary, ResKey, ResourceEntry,
    ResourceReader, State, TextResolution, TextTable, mui_candidates,
    resolve_resource_text_from_reader,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{collections::BTreeMap, fs::File, path::PathBuf};

pub const MAX_LIMIT: usize = 256;
pub const MAX_ITEMS: usize = 1024;
/// Serialized bytes of decoded entries in one reply; the page ends early
/// (with `next_offset`) rather than exceed it.
pub const REPLY_BUDGET: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct Request {
    pub path: PathBuf,
    pub type_filter: Option<ResKey>,
    pub id: Option<ResKey>,
    pub language: Option<u16>,
    /// Explicit `.mui` candidates for linkage; when empty and `auto_mui` is
    /// set, same-named `.mui` files under language folders beside `path`.
    pub mui: Vec<PathBuf>,
    pub auto_mui: bool,
    pub string_id: Option<u32>,
    pub message_id: Option<u32>,
    pub decode: bool,
    pub offset: usize,
    pub limit: usize,
    pub max_items: usize,
    pub hex_window: Option<(usize, usize)>,
}

impl Request {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            type_filter: None,
            id: None,
            language: None,
            mui: Vec::new(),
            auto_mui: true,
            string_id: None,
            message_id: None,
            decode: false,
            offset: 0,
            limit: 32,
            max_items: 64,
            hex_window: None,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct EntryReply {
    #[serde(flatten)]
    pub entry: ResourceEntry,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded: Option<Decoded>,
}

#[derive(Debug, Serialize)]
pub struct Reply {
    pub path: String,
    pub state: State,
    pub diagnostics: Vec<String>,
    pub image: Option<PeSummary>,
    /// Entry counts per type over the whole tree (not only this page).
    pub counts: BTreeMap<String, usize>,
    pub total_entries: usize,
    /// Entries matching the filters.
    pub matching_entries: usize,
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
    pub budget_reached: bool,
    pub entries: Vec<EntryReply>,
    /// This file's MUI configuration, when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mui: Option<Decoded>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mui_candidates: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<TextResolution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linkage: Option<Vec<MuiCheck>>,
}

pub fn report(request: &Request) -> Result<Reply> {
    validate_request(request)?;
    let reader = ResourceReader::open(&request.path, Limits::default())?;
    report_with_reader(request, reader, None)
}

/// Read a report from already-open files. Paths supply display labels only.
/// Only the supplied MUI handles are considered, in their original order.
pub fn report_from_files(
    request: &Request,
    main: File,
    mui_files: Vec<(PathBuf, File)>,
) -> Result<Reply> {
    validate_request(request)?;
    let reader = ResourceReader::from_source(main, Limits::default())
        .with_context(|| format!("reading {}", request.path.display()))?;
    report_with_reader(request, reader, Some(mui_files))
}

fn validate_request(request: &Request) -> Result<()> {
    ensure!(
        (1..=MAX_LIMIT).contains(&request.limit),
        "limit must be in 1..={MAX_LIMIT}"
    );
    ensure!(
        (1..=MAX_ITEMS).contains(&request.max_items),
        "items must be in 1..={MAX_ITEMS}"
    );
    Ok(())
}

fn report_with_reader(
    request: &Request,
    mut reader: ResourceReader<File>,
    mui_files: Option<Vec<(PathBuf, File)>>,
) -> Result<Reply> {
    let options = DecodeOptions {
        max_items: request.max_items,
        hex_window: request.hex_window,
        ..DecodeOptions::default()
    };
    let matching: Vec<ResourceEntry> = reader
        .tree
        .entries
        .iter()
        .filter(|entry| {
            request
                .type_filter
                .as_ref()
                .is_none_or(|key| *key == entry.type_key)
        })
        .filter(|entry| request.id.as_ref().is_none_or(|key| *key == entry.name))
        .filter(|entry| {
            request
                .language
                .is_none_or(|language| entry.language_id() == Some(language))
        })
        .cloned()
        .collect();
    let mut entries = Vec::new();
    let mut used = 0;
    let mut next_offset = None;
    let mut budget_reached = false;
    for (index, entry) in matching.iter().enumerate().skip(request.offset) {
        if entries.len() >= request.limit {
            next_offset = Some(index);
            break;
        }
        let decoded = request.decode.then(|| reader.decode(entry, &options));
        let reply = EntryReply {
            entry: entry.clone(),
            decoded,
        };
        let size = serde_json::to_vec(&reply)
            .map(|bytes| bytes.len())
            .unwrap_or(0);
        if !entries.is_empty() && used + size > REPLY_BUDGET {
            next_offset = Some(index);
            budget_reached = true;
            break;
        }
        used += size;
        entries.push(reply);
    }
    let mui = reader.mui_config().map(|(_, config)| match config {
        Ok(config) => Decoded::Mui(config),
        Err(reason) => Decoded::Unreadable { reason },
    });
    let wants_text = request.string_id.is_some() || request.message_id.is_some();
    let resolve_from_main = mui_files.is_some() && wants_text;
    let candidates: Option<Vec<MuiCandidate>> = match mui_files {
        Some(files) if files.is_empty() => None,
        Some(files) => Some(
            files
                .into_iter()
                .map(|(path, file)| MuiCandidate::Opened(path, file))
                .collect(),
        ),
        None if !request.mui.is_empty() => Some(
            request
                .mui
                .iter()
                .cloned()
                .map(MuiCandidate::Path)
                .collect(),
        ),
        None if request.auto_mui && (wants_text || mui.is_some()) => Some(
            mui_candidates(&request.path, None)
                .into_iter()
                .map(MuiCandidate::Path)
                .collect(),
        ),
        None => None,
    };
    let candidate_paths = candidates.as_ref().map(|candidates| {
        candidates
            .iter()
            .map(|candidate| candidate.path().display().to_string())
            .collect()
    });
    let mut resolution = None;
    let mut linkage = None;
    if candidates.is_some() || resolve_from_main {
        let (table, id) = match (request.string_id, request.message_id) {
            (Some(id), _) => (TextTable::String, id),
            (None, Some(id)) => (TextTable::Message, id),
            // Linkage only: resolve an ID that is never present to collect
            // the checksum comparison of every candidate.
            (None, None) => (TextTable::String, u32::MAX),
        };
        let resolved = resolve_resource_text_from_reader(
            &request.path,
            &mut reader,
            candidates.into_iter().flatten(),
            table,
            id,
            request.language,
        )?;
        if wants_text {
            resolution = Some(resolved);
        } else {
            linkage = Some(resolved.candidates);
        }
    }
    Ok(Reply {
        path: request.path.display().to_string(),
        state: reader.tree.state,
        diagnostics: reader.tree.diagnostics.clone(),
        counts: reader.tree.counts(),
        total_entries: reader.tree.entries.len(),
        matching_entries: matching.len(),
        image: reader.tree.image.take(),
        offset: request.offset,
        limit: request.limit,
        next_offset,
        budget_reached,
        entries,
        mui,
        mui_candidates: candidate_paths,
        resolution,
        linkage,
    })
}

use std::io;
use std::path::Path;

use anyhow::{Result, ensure};
use serde_json::{Value, json};
use zword::{artifact, dex, store};

use super::{FindDexMethodsRequest, State, fit_reply_page, publish_zip_child};

const MEMBER_WINDOW: usize = 32;
const BYTE_WINDOW: u64 = 256 * 1024 * 1024;
const ISSUE_PREVIEW: usize = 4;

pub(super) fn archive(
    request: &FindDexMethodsRequest,
    state: &State,
    path: &Path,
    container_id: Option<&str>,
    limit: usize,
    budget: usize,
) -> Result<Value> {
    let offset = request.offset.unwrap_or(0);
    let member_offset = request.member_offset.unwrap_or(0);
    let members = match artifact::apk_dex_members(path, member_offset, MEMBER_WINDOW) {
        Ok(members) => members,
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::Unsupported) =>
        {
            return Ok(json!({"status": "unsupported", "message": error.to_string()}));
        }
        Err(error) => return Err(error),
    };
    if members.total_entries == 0 {
        return Ok(json!({
            "status": "unsupported",
            "message": "This archive has no standard root DEX members. Pass image to select a nonstandard member.",
        }));
    }
    ensure!(
        member_offset < members.total_entries,
        "member_offset is outside the APK's DEX member inventory"
    );

    let mut rows = Vec::new();
    let mut issues = Vec::new();
    let mut total = 0;
    let mut visited = 0;
    let mut skipped = 0;
    let mut bytes_left = BYTE_WINDOW;
    let member_limit = artifact::MAX_DEX_BYTES.min(state.max_input_bytes);
    for entry in &members.entries {
        let result = if entry.size > member_limit {
            Err(anyhow::anyhow!("DEX member exceeds the input byte limit"))
        } else {
            if entry.size > bytes_left {
                break;
            }
            bytes_left -= entry.size;

            // Keep only snapshots that back returned matches.
            let staging = store::Materialization::new(&state.store)?;
            let remaining = limit - rows.len();
            let start = if remaining == 0 {
                usize::MAX
            } else {
                offset.saturating_sub(total)
            };
            inspect_member(
                request,
                path,
                entry,
                staging.directory(),
                member_limit,
                start,
                remaining.max(1),
            )
            .map(|(child, matches)| (staging, child, matches))
        };
        visited += 1;
        let (staging, child, matches) = match result {
            Ok(result) => result,
            Err(error) => {
                skipped += 1;
                if issues.len() < ISSUE_PREVIEW {
                    issues.push(json!({
                        "index": entry.index,
                        "name": entry.name,
                        "message": error.to_string().chars().take(256).collect::<String>(),
                    }));
                }
                continue;
            }
        };
        total += matches.total;
        if !matches.items.is_empty() {
            let (snapshot, origin_id) = publish_zip_child(state, staging, &child, container_id)?;
            let member = json!({"index": entry.index, "name": entry.name, "origin_id": origin_id});
            for item in matches.items {
                let mut row = serde_json::to_value(item)?;
                row["binary_id"] = json!(snapshot.binary_id);
                row["member"] = member.clone();
                rows.push(row);
            }
        }
    }
    let next_member_offset = if visited < members.entries.len() {
        Some(member_offset + visited)
    } else {
        members.next_offset
    };
    let scan_complete = member_offset == 0 && next_member_offset.is_none() && skipped == 0;
    let next_offset = (offset + rows.len() < total).then_some(offset + rows.len());
    fit_reply_page(
        json!({
            "status": if scan_complete { "complete" } else { "partial" },
            "apk_search": {
                "container_binary_id": container_id,
                "member_offset": member_offset,
                "members_total": members.total_entries,
                "members_searched": visited - skipped,
                "members_skipped": skipped,
                "expanded_bytes_budgeted": BYTE_WINDOW - bytes_left,
                "issues": issues,
                "scan_complete": scan_complete,
            },
            "total": total,
            "offset": offset,
            "methods": rows,
            "next_offset": next_offset,
            "next_member_offset": next_member_offset,
        }),
        "methods",
        offset,
        budget,
    )
}

fn inspect_member(
    request: &FindDexMethodsRequest,
    path: &Path,
    entry: &artifact::ArchiveEntry,
    staging: &Path,
    byte_limit: u64,
    offset: usize,
    limit: usize,
) -> Result<(
    artifact::MaterializedEntry,
    dex::DexPage<dex::DexDefinedMethodMatch>,
)> {
    let child = artifact::materialize_zip_entry(path, entry.index, staging, byte_limit)?;
    ensure!(
        child.entry_name == entry.name && child.size == entry.size,
        "APK changed since its DEX members were listed"
    );
    let bytes = artifact::open_dex_bytes(Path::new(&child.path))?;
    let report = dex::find_defined_methods(
        &bytes,
        &request.name,
        request.class_descriptor.as_deref(),
        offset,
        limit,
    );
    let matches = report.methods.ok_or_else(|| {
        anyhow::anyhow!(
            "{}",
            report
                .issue
                .map_or("DEX lookup did not report matches", |issue| issue.message)
        )
    })?;
    Ok((child, matches))
}

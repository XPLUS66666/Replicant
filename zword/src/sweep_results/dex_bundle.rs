use std::path::Path;

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use super::{
    BatchRecord, EncodedBatch, MAX_INDEX, MAX_ROW_BYTES, STATUSES, SweepResultStatus,
    append_json_row, body_digest, status_code, valid_result_digest,
};

pub(crate) const MAX_DEX_RUN_ROWS: usize = 128;
const MAX_STATUS_BYTES: usize = MAX_DEX_RUN_ROWS.div_ceil(4);
const PREFIX: &str = "db1-";
const SUFFIX: &str = ".dbr";

pub(super) fn max_body_bytes(count: usize) -> usize {
    count * (MAX_ROW_BYTES + 16) + 2
}

pub(super) fn matches_filename(name: &str) -> bool {
    name.starts_with(PREFIX) || name.ends_with(SUFFIX)
}

fn fixed_hex(field: &str, width: usize) -> Result<usize> {
    ensure!(
        field.len() == width
            && field
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "invalid DEX result run coordinate"
    );
    Ok(usize::from_str_radix(field, 16)?)
}

pub(super) fn parse_filename<'a>(
    name: &'a str,
    entries: &mut [(usize, SweepResultStatus); MAX_DEX_RUN_ROWS],
) -> Result<(usize, &'a str)> {
    let stem = name
        .strip_prefix(PREFIX)
        .and_then(|name| name.strip_suffix(SUFFIX))
        .context("invalid DEX result run prefix or suffix")?;
    let (start, remaining) = stem.split_once('-').context("missing DEX run start")?;
    let (count, remaining) = remaining.split_once('-').context("missing DEX run count")?;
    let (statuses, digest) = remaining
        .rsplit_once('-')
        .context("missing DEX run digest")?;
    let start = fixed_hex(start, 6)?;
    let count = fixed_hex(count, 3)?;
    ensure!(
        (1..=MAX_DEX_RUN_ROWS).contains(&count) && start <= MAX_INDEX + 1 - count,
        "DEX result run range exceeds encoding limits"
    );
    ensure!(valid_result_digest(digest), "invalid DEX result run digest");

    let status_bytes = count.div_ceil(4);
    ensure!(
        statuses.len() == (status_bytes * 4).div_ceil(3),
        "invalid DEX result run status length"
    );
    let mut packed = [0; MAX_STATUS_BYTES + 1];
    let decoded = URL_SAFE_NO_PAD.decode_slice(statuses, &mut packed)?;
    ensure!(
        decoded == status_bytes,
        "invalid DEX result run status length"
    );
    let tail = count % 4;
    ensure!(
        tail == 0 || packed[decoded - 1] >> (tail * 2) == 0,
        "nonzero DEX result run status padding"
    );
    for (offset, entry) in entries[..count].iter_mut().enumerate() {
        let status = (packed[offset / 4] >> ((offset % 4) * 2)) & 3;
        *entry = (start + offset, STATUSES[usize::from(status)]);
    }
    Ok((count, digest))
}

pub(super) fn encode<'a, R: BatchRecord + 'a>(
    results: &Path,
    mut rows: impl Iterator<Item = &'a (usize, R)>,
) -> Result<EncodedBatch> {
    let first = rows.next().context("empty DEX result run")?;
    let start = first.0;
    ensure!(
        start <= MAX_INDEX,
        "DEX result run start exceeds encoding limits"
    );

    let mut body = vec![b'['];
    let mut packed = [0; MAX_STATUS_BYTES];
    let mut count = 0;
    for (index, row) in std::iter::once(first).chain(rows) {
        ensure!(
            count < MAX_DEX_RUN_ROWS && *index == start + count && *index <= MAX_INDEX,
            "DEX result run requires a bounded contiguous range"
        );
        append_json_row(&mut body, *index, row, count != 0)?;
        packed[count / 4] |= status_code(row.status()) << ((count % 4) * 2);
        count += 1;
    }
    body.push(b']');
    ensure!(
        body.len() <= max_body_bytes(count),
        "DEX result run exceeds its byte limit"
    );
    let statuses = URL_SAFE_NO_PAD.encode(&packed[..count.div_ceil(4)]);
    let sha256 = body_digest(&body);
    let destination = results.join(format!(
        "{PREFIX}{start:06x}-{count:03x}-{statuses}-{sha256}{SUFFIX}"
    ));
    Ok(EncodedBatch {
        destination,
        body,
        sha256,
    })
}

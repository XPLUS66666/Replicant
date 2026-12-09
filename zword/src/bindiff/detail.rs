//! What differs inside one matched pair: basic blocks, calls, strings and
//! constants from a fresh decode of both bodies, and a line diff of the two
//! pseudocode texts with addresses normalised.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Value, json};

use crate::{function_index::FunctionIndex, image::Image, onecall::hex};

use super::{
    features::{Decoded, Features, FunctionDecoder, Hash, Isa, Layout, string_at},
    matcher::{Resolver, Target, dice, observed_name},
    result::Diff,
};

/// Rows of each block and reference list in a reply.
const MAX_LISTED: usize = 64;
/// Block pairs scored after equal blocks are paired.
const MAX_BLOCK_SCORES: usize = 250_000;
const MIN_BLOCK_SCORE: u32 = 500;
/// Pseudocode lines compared on each side.
pub(crate) const MAX_DIFF_LINES: usize = 4_000;
/// Edit distance at which the line diff gives up.
const MAX_EDITS: usize = 2_000;
const CONTEXT_LINES: usize = 3;

/// One build of the pair.
pub(crate) struct PairSide<'a> {
    pub index: &'a FunctionIndex,
    pub features: &'a Features,
    pub image: &'a Image,
    pub ordinal: u32,
}

/// Map ordinals of either build to pair indexes.
pub(crate) struct PairMap {
    old: HashMap<u32, u32>,
    new: HashMap<u32, u32>,
}

impl PairMap {
    pub fn new(diff: &Diff) -> Self {
        let mut map = Self {
            old: HashMap::with_capacity(diff.pairs.len()),
            new: HashMap::with_capacity(diff.pairs.len()),
        };
        for (at, pair) in diff.pairs.iter().enumerate() {
            map.old.insert(pair.old, at as u32);
            map.new.insert(pair.new, at as u32);
        }
        map
    }

    fn of(&self, is_new: bool, ordinal: u32) -> Option<u32> {
        if is_new {
            self.new.get(&ordinal).copied()
        } else {
            self.old.get(&ordinal).copied()
        }
    }
}

/// The name a matched pair shows in normalised text: the old build's
/// observed name, else the new build's, else `fn_<pair>`.
fn pair_label(diff: &Diff, old: &FunctionIndex, new: &FunctionIndex, pair: u32) -> String {
    let row = &diff.pairs[pair as usize];
    observed_name(old, row.old as usize)
        .or_else(|| observed_name(new, row.new as usize))
        .map_or_else(|| format!("fn_{pair}"), str::to_owned)
}

struct Labeller<'a> {
    diff: &'a Diff,
    pairs: &'a PairMap,
    old_index: &'a FunctionIndex,
    new_index: &'a FunctionIndex,
}

impl Labeller<'_> {
    fn function(&self, is_new: bool, ordinal: u32, index: &FunctionIndex) -> String {
        match self.pairs.of(is_new, ordinal) {
            Some(pair) => pair_label(self.diff, self.old_index, self.new_index, pair),
            None => {
                let address = index.function(ordinal as usize).address;
                format!(
                    "{} function {} (unmatched)",
                    if is_new { "new" } else { "old" },
                    hex(address)
                )
            }
        }
    }
}

fn decode(side: &PairSide<'_>, isa: Isa) -> Decoded {
    let function = &side.features.functions[side.ordinal as usize];
    FunctionDecoder::new(side.image, isa).decode(function.address, function.end)
}

/// Per instruction: the strict token combined with what its references
/// name, as [`super::matcher::combined_tokens`] does from stored features.
fn tokens(decoded: &Decoded, resolver: &Resolver<'_>, pairs: &PairMap, is_new: bool) -> Vec<u32> {
    let mut at = 0;
    let references = &decoded.references;
    decoded
        .instructions
        .iter()
        .enumerate()
        .map(|(ordinal, instruction)| {
            let mut hash = Hash::new(b'C');
            hash.u32(instruction.strict);
            while at < references.len() && references[at].instruction as usize <= ordinal {
                let reference = references[at];
                if reference.instruction as usize == ordinal {
                    hash.byte(reference.kind as u8);
                    match resolver.target(reference.kind, reference.target) {
                        Target::Function(function) => match pairs.of(is_new, function) {
                            Some(pair) => {
                                hash.byte(1);
                                hash.u32(pair);
                            }
                            None => hash.byte(2),
                        },
                        Target::Import(name) => {
                            hash.byte(3);
                            hash.bytes(name.as_bytes());
                        }
                        Target::String(text) => {
                            hash.byte(4);
                            hash.u64(text);
                        }
                        Target::Other => hash.byte(5),
                    }
                }
                at += 1;
            }
            hash.finish32()
        })
        .collect()
}

fn block_json(decoded: &Decoded, first: u32, end: u32) -> Value {
    let start = decoded.instructions[first as usize].address;
    let last = decoded.instructions[end as usize - 1].address;
    json!({
        "address": hex(start),
        "last_instruction": hex(last),
        "instructions": end - first,
    })
}

fn sequence(tokens: &[u32], first: u32, end: u32) -> &[u32] {
    &tokens[first as usize..end as usize]
}

/// Pair the basic blocks of two bodies and list what changed.
fn blocks(old: &Decoded, old_tokens: &[u32], new: &Decoded, new_tokens: &[u32]) -> Value {
    let old_blocks = old.blocks();
    let new_blocks = new.blocks();
    let hash_of = |tokens: &[u32]| {
        let mut hash = Hash::new(b'B');
        for token in tokens {
            hash.u32(*token);
        }
        hash.finish()
    };
    let mut by_hash: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (at, block) in old_blocks.iter().enumerate() {
        by_hash
            .entry(hash_of(sequence(old_tokens, block.first, block.end)))
            .or_default()
            .push(at);
    }
    for list in by_hash.values_mut() {
        list.reverse();
    }
    let mut old_used = vec![false; old_blocks.len()];
    let mut new_used = vec![false; new_blocks.len()];
    let mut unchanged = 0;
    for (at, block) in new_blocks.iter().enumerate() {
        if let Some(list) = by_hash.get_mut(&hash_of(sequence(new_tokens, block.first, block.end)))
            && let Some(old_at) = list.pop()
        {
            old_used[old_at] = true;
            new_used[at] = true;
            unchanged += 1;
        }
    }
    let rest_old: Vec<usize> = (0..old_blocks.len()).filter(|at| !old_used[*at]).collect();
    let rest_new: Vec<usize> = (0..new_blocks.len()).filter(|at| !new_used[*at]).collect();
    let mut changed = Vec::new();
    let bounded = rest_old.len().saturating_mul(rest_new.len()) > MAX_BLOCK_SCORES;
    if !bounded {
        let sorted = |tokens: &[u32]| {
            let mut tokens = tokens.to_vec();
            tokens.sort_unstable();
            tokens
        };
        let old_sorted: Vec<Vec<u32>> = rest_old
            .iter()
            .map(|at| {
                let block = &old_blocks[*at];
                sorted(sequence(old_tokens, block.first, block.end))
            })
            .collect();
        let new_sorted: Vec<Vec<u32>> = rest_new
            .iter()
            .map(|at| {
                let block = &new_blocks[*at];
                sorted(sequence(new_tokens, block.first, block.end))
            })
            .collect();
        let mut scored = Vec::new();
        for (i, left) in old_sorted.iter().enumerate() {
            for (j, right) in new_sorted.iter().enumerate() {
                let score = dice(left, right).unwrap_or(0);
                if score >= MIN_BLOCK_SCORE {
                    scored.push((std::cmp::Reverse(score), rest_old[i], rest_new[j]));
                }
            }
        }
        scored.sort_unstable();
        for (std::cmp::Reverse(score), o, n) in scored {
            if !old_used[o] && !new_used[n] {
                old_used[o] = true;
                new_used[n] = true;
                changed.push((o, n, score));
            }
        }
        changed.sort_unstable_by_key(|(o, _, _)| *o);
    }
    let removed: Vec<usize> = (0..old_blocks.len()).filter(|at| !old_used[*at]).collect();
    let added: Vec<usize> = (0..new_blocks.len()).filter(|at| !new_used[*at]).collect();
    json!({
        "old_blocks": old_blocks.len(),
        "new_blocks": new_blocks.len(),
        "unchanged": unchanged,
        "changed_total": changed.len(),
        "changed": changed.iter().take(MAX_LISTED).map(|(o, n, score)| json!({
            "old": block_json(old, old_blocks[*o].first, old_blocks[*o].end),
            "new": block_json(new, new_blocks[*n].first, new_blocks[*n].end),
            "similarity": score,
        })).collect::<Vec<_>>(),
        "removed_total": removed.len(),
        "removed": removed.iter().take(MAX_LISTED).map(|at| block_json(old, old_blocks[*at].first, old_blocks[*at].end)).collect::<Vec<_>>(),
        "added_total": added.len(),
        "added": added.iter().take(MAX_LISTED).map(|at| block_json(new, new_blocks[*at].first, new_blocks[*at].end)).collect::<Vec<_>>(),
        "pairing": if bounded { "equal_blocks_only" } else { "equal_then_similar" },
    })
}

/// Calls, strings and constants of one body, as display labels.
fn references(
    decoded: &Decoded,
    side: &PairSide<'_>,
    resolver: &Resolver<'_>,
    labeller: &Labeller<'_>,
    is_new: bool,
) -> [Vec<String>; 3] {
    let (mut calls, mut strings) = (Vec::new(), Vec::new());
    for reference in &decoded.references {
        let target = resolver.target(reference.kind, reference.target);
        if reference.kind.is_transfer() {
            calls.push(match target {
                Target::Function(ordinal) => labeller.function(is_new, ordinal, side.index),
                Target::Import(name) => name.to_owned(),
                _ => format!("{} (no function or import)", hex(reference.target)),
            });
        } else if let Target::String(_) = target
            && let Some(text) = string_at(side.image, reference.target)
        {
            strings.push(text);
        }
    }
    let constants = decoded.constants.iter().map(|value| hex(*value)).collect();
    [calls, strings, constants]
}

/// Items of `left` missing from `right`, with multiplicity.
fn minus(left: &[String], right: &[String]) -> Vec<String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for item in right {
        *counts.entry(item).or_default() += 1;
    }
    let mut out = Vec::new();
    for item in left {
        match counts.get_mut(item.as_str()) {
            Some(count) if *count > 0 => *count -= 1,
            _ => out.push(item.clone()),
        }
    }
    out.sort();
    out
}

fn listed(items: Vec<String>) -> Value {
    json!({
        "total": items.len(),
        "items": items.into_iter().take(MAX_LISTED).collect::<Vec<_>>(),
    })
}

/// Blocks and references of a pair.
pub(crate) fn code(
    diff: &Diff,
    pairs: &PairMap,
    old: &PairSide<'_>,
    new: &PairSide<'_>,
    isa: Isa,
) -> Value {
    let old_resolver = Resolver::new(old.features, old.index);
    let new_resolver = Resolver::new(new.features, new.index);
    let old_decoded = decode(old, isa);
    let new_decoded = decode(new, isa);
    let old_tokens = tokens(&old_decoded, &old_resolver, pairs, false);
    let new_tokens = tokens(&new_decoded, &new_resolver, pairs, true);
    let labeller = Labeller {
        diff,
        pairs,
        old_index: old.index,
        new_index: new.index,
    };
    let [old_calls, old_strings, old_constants] =
        references(&old_decoded, old, &old_resolver, &labeller, false);
    let [new_calls, new_strings, new_constants] =
        references(&new_decoded, new, &new_resolver, &labeller, true);
    json!({
        "blocks": blocks(&old_decoded, &old_tokens, &new_decoded, &new_tokens),
        "calls": {
            "added": listed(minus(&new_calls, &old_calls)),
            "removed": listed(minus(&old_calls, &new_calls)),
        },
        "strings": {
            "added": listed(minus(&new_strings, &old_strings)),
            "removed": listed(minus(&old_strings, &new_strings)),
        },
        "constants": {
            "added": listed(minus(&new_constants, &old_constants)),
            "removed": listed(minus(&old_constants, &new_constants)),
        },
        "instructions": {"old": old_decoded.instructions.len(), "new": new_decoded.instructions.len()},
    })
}

/// Rewrites the addresses in pseudocode of one build so the text of two
/// builds compares: a function becomes its pair label, an address inside
/// the function `L<n>`, a string its quoted text, other mapped addresses
/// `data_<n>`, numbered by first use.
pub(crate) struct Normaliser<'a> {
    labeller: &'a Labeller<'a>,
    side: &'a PairSide<'a>,
    layout: Layout,
    is_new: bool,
    labels: HashMap<u64, String>,
    next_label: usize,
    next_data: usize,
}

impl<'a> Normaliser<'a> {
    fn new(labeller: &'a Labeller<'a>, side: &'a PairSide<'a>, is_new: bool) -> Self {
        Self {
            labeller,
            side,
            layout: Layout::new(side.image),
            is_new,
            labels: HashMap::new(),
            next_label: 0,
            next_data: 0,
        }
    }

    fn address(&mut self, value: u64, label: bool) -> Option<String> {
        if let Some(known) = self.labels.get(&value) {
            return Some(known.clone());
        }
        let function = &self.side.features.functions[self.side.ordinal as usize];
        let inside = value >= function.address && value < function.end.max(function.address + 1);
        let text = if label {
            self.next_label += 1;
            format!("L{}", self.next_label)
        } else if let Some(entry) = self.side.index.at_entry(value) {
            match self.labeller.pairs.of(self.is_new, entry.ordinal as u32) {
                Some(pair) => pair_label(
                    self.labeller.diff,
                    self.labeller.old_index,
                    self.labeller.new_index,
                    pair,
                ),
                None => "fn_unmatched".to_owned(),
            }
        } else if inside && value >= 0x1000 {
            self.next_label += 1;
            format!("L{}", self.next_label)
        } else if !(value >= 0x1000 && self.layout.is_mapped(value)) {
            return None;
        } else if let Some(text) = string_at(self.side.image, value) {
            format!("{text:?}")
        } else {
            self.next_data += 1;
            format!("data_{}", self.next_data)
        };
        self.labels.insert(value, text.clone());
        Some(text)
    }

    pub fn line(&mut self, line: &str) -> String {
        let line = strip_address_comments(line);
        let bytes = line.as_bytes();
        let mut out = String::with_capacity(line.len());
        let mut at = 0;
        while at < bytes.len() {
            let start = at;
            if bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_' {
                while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                    at += 1;
                }
                let word = &line[start..at];
                let parsed = if let Some(digits) = word.strip_prefix("0x") {
                    u64::from_str_radix(digits, 16).ok().map(|v| (v, false))
                } else if let Some(digits) = word.strip_prefix("sub_") {
                    u64::from_str_radix(digits, 16).ok().map(|v| (v, false))
                } else if let Some(digits) = word.strip_prefix("L_") {
                    u64::from_str_radix(digits, 16).ok().map(|v| (v, true))
                } else {
                    None
                };
                match parsed.and_then(|(value, label)| self.address(value, label)) {
                    Some(text) => out.push_str(&text),
                    None => out.push_str(word),
                }
            } else {
                let character = line[at..].chars().next().unwrap_or(' ');
                out.push(character);
                at += character.len_utf8();
            }
        }
        out
    }
}

/// Remove ` /* 0x1234 */` address notes the decompiler puts after strings.
fn strip_address_comments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(at) = rest.find(" /* 0x") {
        let after = &rest[at + 6..];
        let digits = after
            .bytes()
            .take_while(|byte| byte.is_ascii_hexdigit())
            .count();
        if digits > 0 && after[digits..].starts_with(" */") {
            out.push_str(&rest[..at]);
            rest = &after[digits + 3..];
        } else {
            out.push_str(&rest[..at + 6]);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// One line of a hunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Edit {
    Same(usize, usize),
    Removed(usize),
    Added(usize),
}

/// Myers' diff of two line lists. `None` when the edit distance passes
/// [`MAX_EDITS`].
pub(crate) fn line_diff(old: &[String], new: &[String]) -> Option<Vec<Edit>> {
    let (n, m) = (old.len() as isize, new.len() as isize);
    let max = (n + m) as usize;
    let limit = max.min(MAX_EDITS);
    let offset = limit as isize + 1;
    let mut v = vec![0_isize; 2 * limit + 3];
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let mut found = None;
    for d in 0..=limit as isize {
        // The frontier before step d, for k in -d-1..=d+1.
        trace.push(v[(offset - d - 1) as usize..=(offset + d + 1) as usize].to_vec());
        let mut k = -d;
        while k <= d {
            let index = (k + offset) as usize;
            let mut x = if k == -d || (k != d && v[index - 1] < v[index + 1]) {
                v[index + 1]
            } else {
                v[index - 1] + 1
            };
            let mut y = x - k;
            while x < n && y < m && old[x as usize] == new[y as usize] {
                x += 1;
                y += 1;
            }
            v[index] = x;
            if x >= n && y >= m {
                found = Some(d);
                break;
            }
            k += 2;
        }
        if found.is_some() {
            break;
        }
    }
    let distance = found?;
    // Walk back through the saved frontiers.
    let mut edits = Vec::new();
    let (mut x, mut y) = (n, m);
    for d in (1..=distance).rev() {
        let v = &trace[d as usize];
        let k = x - y;
        let index = |k: isize| (k + d + 1) as usize;
        let previous_k = if k == -d || (k != d && v[index(k - 1)] < v[index(k + 1)]) {
            k + 1
        } else {
            k - 1
        };
        let previous_x = v[index(previous_k)];
        let previous_y = previous_x - previous_k;
        while x > previous_x && y > previous_y {
            x -= 1;
            y -= 1;
            edits.push(Edit::Same(x as usize, y as usize));
        }
        if x == previous_x {
            y -= 1;
            edits.push(Edit::Added(y as usize));
        } else {
            x -= 1;
            edits.push(Edit::Removed(x as usize));
        }
    }
    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        edits.push(Edit::Same(x as usize, y as usize));
    }
    edits.reverse();
    Some(edits)
}

/// Hunk lines: every changed line with up to three equal lines around it,
/// and a `@@` header line per hunk.
pub(crate) fn hunk_lines(edits: &[Edit], old: &[String], new: &[String]) -> Vec<Value> {
    let changed: Vec<bool> = edits
        .iter()
        .map(|edit| !matches!(edit, Edit::Same(..)))
        .collect();
    let mut keep = vec![false; edits.len()];
    for (at, is_changed) in changed.iter().enumerate() {
        if *is_changed {
            let low = at.saturating_sub(CONTEXT_LINES);
            let high = (at + CONTEXT_LINES + 1).min(edits.len());
            keep[low..high].iter_mut().for_each(|slot| *slot = true);
        }
    }
    let mut lines = Vec::new();
    let mut at = 0;
    while at < edits.len() {
        if !keep[at] {
            at += 1;
            continue;
        }
        let end = (at..edits.len()).find(|i| !keep[*i]).unwrap_or(edits.len());
        let first_old = edits[at..end].iter().find_map(|edit| match edit {
            Edit::Same(o, _) | Edit::Removed(o) => Some(*o),
            Edit::Added(_) => None,
        });
        let first_new = edits[at..end].iter().find_map(|edit| match edit {
            Edit::Same(_, n) | Edit::Added(n) => Some(*n),
            Edit::Removed(_) => None,
        });
        lines.push(json!({
            "kind": "hunk",
            "old_line": first_old.map(|line| line + 1),
            "new_line": first_new.map(|line| line + 1),
        }));
        for edit in &edits[at..end] {
            lines.push(match edit {
                Edit::Same(o, _) => json!({"kind": " ", "text": old[*o]}),
                Edit::Removed(o) => json!({"kind": "-", "text": old[*o]}),
                Edit::Added(n) => json!({"kind": "+", "text": new[*n]}),
            });
        }
        at = end;
    }
    lines
}

/// Normalise two pseudocode texts and diff them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pseudocode(
    diff: &Diff,
    pairs: &PairMap,
    old: &PairSide<'_>,
    new: &PairSide<'_>,
    old_text: &str,
    new_text: &str,
    offset: usize,
    limit: usize,
) -> Value {
    let labeller = Labeller {
        diff,
        pairs,
        old_index: old.index,
        new_index: new.index,
    };
    let mut cut = false;
    let mut normalise = |text: &str, side: &PairSide<'_>, is_new: bool| -> Vec<String> {
        let mut normaliser = Normaliser::new(&labeller, side, is_new);
        let lines: Vec<String> = text
            .lines()
            .filter(|line| !line.starts_with("// "))
            .take(MAX_DIFF_LINES + 1)
            .map(|line| normaliser.line(line))
            .collect();
        if lines.len() > MAX_DIFF_LINES {
            cut = true;
        }
        lines.into_iter().take(MAX_DIFF_LINES).collect()
    };
    let old_lines = normalise(old_text, old, false);
    let new_lines = normalise(new_text, new, true);
    let mut reply = json!({
        "old_lines": old_lines.len(),
        "new_lines": new_lines.len(),
        "lines_cut_at": if cut { Some(MAX_DIFF_LINES) } else { None },
    });
    match line_diff(&old_lines, &new_lines) {
        Some(edits) => {
            let added = edits.iter().filter(|e| matches!(e, Edit::Added(_))).count();
            let removed = edits
                .iter()
                .filter(|e| matches!(e, Edit::Removed(_)))
                .count();
            let lines = hunk_lines(&edits, &old_lines, &new_lines);
            let total = lines.len();
            let end = offset.saturating_add(limit).min(total);
            reply["status"] = json!(if cut { "partial" } else { "complete" });
            reply["equal"] = json!(added == 0 && removed == 0);
            reply["lines_added"] = json!(added);
            reply["lines_removed"] = json!(removed);
            reply["total"] = json!(total);
            reply["offset"] = json!(offset);
            reply["hunk_lines"] = json!(lines.get(offset.min(total)..end).unwrap_or_default());
            reply["next_offset"] = json!((end < total).then_some(end));
        }
        None => {
            reply["status"] = json!("partial");
            reply["message"] = json!(format!(
                "The texts differ in more than {MAX_EDITS} lines; no line diff is given. Read both with decompile."
            ));
        }
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.split(' ').map(str::to_owned).collect()
    }

    fn apply(edits: &[Edit], old: &[String], new: &[String]) -> (Vec<String>, Vec<String>) {
        let mut left = Vec::new();
        let mut right = Vec::new();
        for edit in edits {
            match edit {
                Edit::Same(o, n) => {
                    assert_eq!(old[*o], new[*n]);
                    left.push(old[*o].clone());
                    right.push(new[*n].clone());
                }
                Edit::Removed(o) => left.push(old[*o].clone()),
                Edit::Added(n) => right.push(new[*n].clone()),
            }
        }
        (left, right)
    }

    #[test]
    fn line_diff_reproduces_both_sides_with_minimal_edits() {
        for (a, b, distance) in [
            ("a b c a b b a", "c b a b a c", 5),
            ("x", "x", 0),
            ("a b", "c d", 4),
            ("a b c d", "a c d e", 2),
        ] {
            let (old, new) = (lines(a), lines(b));
            let edits = line_diff(&old, &new).unwrap();
            let (left, right) = apply(&edits, &old, &new);
            assert_eq!(left, old);
            assert_eq!(right, new);
            let changes = edits
                .iter()
                .filter(|e| !matches!(e, Edit::Same(..)))
                .count();
            assert_eq!(changes, distance, "{a} -> {b}");
        }
        let empty: Vec<String> = Vec::new();
        assert_eq!(line_diff(&empty, &empty).unwrap(), Vec::new());
        assert_eq!(
            line_diff(&empty, &lines("a")).unwrap(),
            vec![Edit::Added(0)]
        );
    }

    #[test]
    fn hunks_keep_three_lines_of_context() {
        let old: Vec<String> = (0..20).map(|i| i.to_string()).collect();
        let mut new = old.clone();
        new[10] = "ten".to_owned();
        let edits = line_diff(&old, &new).unwrap();
        let hunks = hunk_lines(&edits, &old, &new);
        // One header, three before, removed and added, three after.
        assert_eq!(hunks.len(), 1 + 3 + 2 + 3);
        assert_eq!(hunks[0]["old_line"], 8);
        assert_eq!(hunks[4]["kind"], "-");
        assert_eq!(hunks[5]["text"], "ten");
    }

    #[test]
    fn address_notes_are_removed() {
        assert_eq!(
            strip_address_comments("f(\"a\" /* 0x56848 */, 1) /* 0xzz */"),
            "f(\"a\", 1) /* 0xzz */"
        );
    }
}

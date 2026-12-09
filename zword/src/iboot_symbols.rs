//! iBoot symbolication. Every record says whether it is observed (bytes and
//! pointers read from the image) or inferred (a label derived from usage or
//! shape), with its evidence.
//!
//! - Console command tables: records of `{name *, handler *, help *}` whose
//!   pointers reach a short lowercase string, code, and a string or NULL.
//!   Names, help text and handler addresses are observed; the `cmd_<name>`
//!   handler label is inferred.
//! - Environment defaults: `{name *, value *}` string-pointer pairs with at
//!   least one well-known iBoot variable name. Observed strings, inferred
//!   table role.
//! - `panic(__func__, fmt, ...)` call sites (AArch64): the callee most often
//!   called with an identifier string in x0 and a string in x1 is labelled
//!   `panic`; each caller is labelled with its `__func__` string.
//! - `task_create(name, routine, ...)` call sites: a short string in x0 and a
//!   code address in x1; the routine gets `task_<name>`.
//! - printf-family: the callee most often called with a `%` format in x0.
//! - Library routines recognised by shape (strlen, memset/bzero, memcpy):
//!   small leaf loops classified by their loads, stores and compares.
//! - Source paths and assertion strings are observed strings.
//!
//! Device driver tables and Image4 callback tables are not recognised; they
//! are reported as unsupported.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::firmware_base::RawArch;

const MAX_STRINGS: usize = 200_000;
const MAX_CALL_SITES: usize = 2_000_000;
const MAX_RECORDS: usize = 20_000;
const MAX_SHAPE_TARGETS: usize = 50_000;

const KNOWN_ENV: &[&str] = &[
    "auto-boot",
    "boot-args",
    "boot-command",
    "boot-device",
    "boot-partition",
    "boot-path",
    "bootdelay",
    "debug-uarts",
    "idle-off",
    "display-color-space",
    "display-timing",
    "framebuffer-memory",
    "secure-boot",
];

#[derive(Debug, Clone, Serialize)]
pub struct Label {
    pub address: u64,
    pub name: String,
    /// Always `inferred` for labels: the image holds no symbol table.
    pub basis: &'static str,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConsoleCommand {
    pub table_address: u64,
    pub name: String,
    pub handler: u64,
    pub help: Option<String>,
    pub basis: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvDefault {
    pub table_address: u64,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Task {
    pub name: String,
    pub routine: u64,
    pub call_site: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObservedString {
    pub address: u64,
    pub text: String,
}

#[derive(Debug, Default, Serialize)]
pub struct IbootSymbols {
    pub commands: Vec<ConsoleCommand>,
    pub env_defaults: Vec<EnvDefault>,
    pub tasks: Vec<Task>,
    pub functions: Vec<Label>,
    pub source_paths: Vec<ObservedString>,
    pub unsupported: Vec<&'static str>,
    pub truncated: bool,
}

struct Image<'a> {
    bytes: &'a [u8],
    base: u64,
    code_end: u64,
    arch: RawArch,
}

impl Image<'_> {
    fn offset(&self, address: u64) -> Option<usize> {
        let offset = address.checked_sub(self.base)?;
        (offset < self.bytes.len() as u64).then_some(offset as usize)
    }

    fn is_code(&self, address: u64) -> bool {
        address % 4 == 0
            && address
                .checked_sub(self.base)
                .is_some_and(|offset| offset < self.code_end)
    }

    fn string(&self, address: u64, limit: usize) -> Option<String> {
        let offset = self.offset(address)?;
        let window = &self.bytes[offset..self.bytes.len().min(offset + limit + 1)];
        let end = window.iter().position(|&byte| byte == 0)?;
        let text = &window[..end];
        text.iter()
            .all(|byte| (0x20..0x7f).contains(byte) || matches!(byte, b'\n' | b'\t'))
            .then(|| String::from_utf8_lossy(text).into_owned())
    }

    fn pointer(&self, offset: usize) -> Option<u64> {
        match self.arch {
            RawArch::Aarch64 => Some(u64::from_le_bytes(
                self.bytes.get(offset..offset + 8)?.try_into().ok()?,
            )),
            RawArch::Arm32 => Some(u64::from(u32::from_le_bytes(
                self.bytes.get(offset..offset + 4)?.try_into().ok()?,
            ))),
        }
    }

    fn word(&self, offset: u64) -> Option<u32> {
        let offset = usize::try_from(offset).ok()?;
        Some(u32::from_le_bytes(
            self.bytes.get(offset..offset + 4)?.try_into().ok()?,
        ))
    }
}

fn is_command_name(text: &str) -> bool {
    (1..=32).contains(&text.len())
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_?".contains(&byte)
        })
}

fn is_env_name(text: &str) -> bool {
    (2..=48).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte))
}

fn is_identifier(text: &str) -> bool {
    (3..=64).contains(&text.len())
        && text
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Run every recognizer over a plaintext image loaded at `base`.
pub fn symbolicate(bytes: &[u8], arch: RawArch, base: u64, code_end: u64) -> IbootSymbols {
    let image = Image {
        bytes,
        base,
        code_end: code_end.min(bytes.len() as u64),
        arch,
    };
    let mut symbols = IbootSymbols {
        unsupported: vec!["device_driver_tables", "image4_callback_tables"],
        ..Default::default()
    };
    command_tables(&image, &mut symbols);
    env_tables(&image, &mut symbols);
    source_paths(&image, &mut symbols);
    if arch == RawArch::Aarch64 {
        let sites = call_sites(&image);
        call_site_labels(&image, &sites, &mut symbols);
        shape_labels(&image, &sites, &mut symbols);
    } else {
        symbols.unsupported.push("arm32_call_site_and_shape_labels");
    }
    for command in &symbols.commands {
        symbols.functions.push(Label {
            address: command.handler,
            name: format!("cmd_{}", command.name.replace(['-', '?'], "_")),
            basis: "inferred",
            evidence: format!(
                "handler pointer of console command {:?} in the table at 0x{:x}",
                command.name, command.table_address
            ),
        });
    }
    for task in &symbols.tasks {
        symbols.functions.push(Label {
            address: task.routine,
            name: format!("task_{}", task.name.replace([' ', '-'], "_")),
            basis: "inferred",
            evidence: format!("routine argument of task_create at 0x{:x}", task.call_site),
        });
    }
    symbols
        .functions
        .sort_by(|a, b| a.address.cmp(&b.address).then(a.name.cmp(&b.name)));
    symbols
        .functions
        .dedup_by(|a, b| a.address == b.address && a.name == b.name);
    if symbols.functions.len() > MAX_RECORDS {
        symbols.functions.truncate(MAX_RECORDS);
        symbols.truncated = true;
    }
    symbols
}

fn command_tables(image: &Image<'_>, symbols: &mut IbootSymbols) {
    let width = match image.arch {
        RawArch::Aarch64 => 8,
        RawArch::Arm32 => 4,
    };
    let start = (image.code_end as usize).next_multiple_of(width);
    let mut offset = start;
    while offset + 3 * width <= image.bytes.len() {
        let mut best: Option<(usize, Vec<ConsoleCommand>)> = None;
        for stride in [3 * width, 4 * width] {
            let mut records = Vec::new();
            let mut at = offset;
            while at + 3 * width <= image.bytes.len() && records.len() < 4096 {
                let (Some(name), Some(handler), Some(help)) = (
                    image.pointer(at),
                    image.pointer(at + width),
                    image.pointer(at + 2 * width),
                ) else {
                    break;
                };
                let Some(name) = image.string(name, 32).filter(|text| is_command_name(text)) else {
                    break;
                };
                if !image.is_code(handler) {
                    break;
                }
                let help = if help == 0 {
                    None
                } else {
                    match image.string(help, 256) {
                        Some(text) => Some(text),
                        None => break,
                    }
                };
                records.push(ConsoleCommand {
                    table_address: image.base + offset as u64,
                    name,
                    handler,
                    help,
                    basis: "observed",
                });
                at += stride;
            }
            if records.len() >= 3
                && best
                    .as_ref()
                    .is_none_or(|(_, old)| records.len() > old.len())
            {
                best = Some((stride, records));
            }
        }
        if let Some((stride, records)) = best {
            offset += stride * records.len();
            for record in records {
                if symbols.commands.len() == MAX_RECORDS {
                    symbols.truncated = true;
                    return;
                }
                symbols.commands.push(record);
            }
        } else {
            offset += width;
        }
    }
}

fn env_tables(image: &Image<'_>, symbols: &mut IbootSymbols) {
    let width = match image.arch {
        RawArch::Aarch64 => 8,
        RawArch::Arm32 => 4,
    };
    let mut offset = (image.code_end as usize).next_multiple_of(width);
    while offset + 2 * width <= image.bytes.len() {
        let mut pairs = Vec::new();
        let mut at = offset;
        while let (Some(name), Some(value)) = (image.pointer(at), image.pointer(at + width)) {
            let Some(name) = image.string(name, 48).filter(|text| is_env_name(text)) else {
                break;
            };
            let Some(value) = image.string(value, 256) else {
                break;
            };
            pairs.push(EnvDefault {
                table_address: image.base + offset as u64,
                name,
                value,
            });
            at += 2 * width;
            if pairs.len() == 1024 {
                break;
            }
        }
        if pairs.len() >= 3
            && pairs
                .iter()
                .any(|pair| KNOWN_ENV.contains(&pair.name.as_str()))
        {
            offset = at;
            for pair in pairs {
                if symbols.env_defaults.len() == MAX_RECORDS {
                    symbols.truncated = true;
                    return;
                }
                symbols.env_defaults.push(pair);
            }
        } else {
            offset += width;
        }
    }
}

fn source_paths(image: &Image<'_>, symbols: &mut IbootSymbols) {
    let mut count = 0;
    for start in crate::firmware_base::string_starts(image.bytes) {
        count += 1;
        if count > MAX_STRINGS {
            symbols.truncated = true;
            break;
        }
        let Some(text) = image.string(image.base + start, 512) else {
            continue;
        };
        let source = [".c", ".cpp", ".h", ".S", ".s", ".m"]
            .iter()
            .any(|suffix| text.ends_with(suffix))
            && text.contains('/')
            && !text.contains(' ');
        let assertion = text.contains("ASSERT") || text.contains("assert");
        if source || assertion {
            if symbols.source_paths.len() == MAX_RECORDS {
                symbols.truncated = true;
                break;
            }
            symbols.source_paths.push(ObservedString {
                address: image.base + start,
                text,
            });
        }
    }
}

struct CallSite {
    site: u64,
    target: u64,
    args: [Option<u64>; 4],
}

fn sign_extend(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// Linear sweep of the code region tracking constant addresses built with
/// ADRP/ADD/ADR into x0..x30, recording BL sites with their x0..x3.
fn call_sites(image: &Image<'_>) -> Vec<CallSite> {
    let mut sites = Vec::new();
    let mut registers: [Option<u64>; 32] = [None; 32];
    let mut offset = 0_u64;
    while offset + 4 <= image.code_end {
        let Some(insn) = image.word(offset) else {
            break;
        };
        let pc = image.base + offset;
        let rd = (insn & 31) as usize;
        if insn & 0x9f00_0000 == 0x9000_0000 {
            // ADRP
            let immediate = (u64::from(insn >> 5) & 0x7_ffff) << 2 | u64::from(insn >> 29) & 3;
            let page = (pc & !0xfff) as i64 + (sign_extend(immediate, 21) << 12);
            registers[rd] = u64::try_from(page).ok();
        } else if insn & 0x9f00_0000 == 0x1000_0000 {
            // ADR
            let immediate = (u64::from(insn >> 5) & 0x7_ffff) << 2 | u64::from(insn >> 29) & 3;
            registers[rd] = u64::try_from(pc as i64 + sign_extend(immediate, 21)).ok();
        } else if insn & 0xff80_0000 == 0x9100_0000 {
            // ADD Xd, Xn, #imm{, LSL #12}
            let rn = ((insn >> 5) & 31) as usize;
            let mut immediate = u64::from((insn >> 10) & 0xfff);
            if insn & (1 << 22) != 0 {
                immediate <<= 12;
            }
            registers[rd] = registers[rn].map(|value| value.wrapping_add(immediate));
        } else if insn & 0xfc00_0000 == 0x9400_0000 {
            // BL
            let target = pc as i64 + sign_extend(u64::from(insn & 0x03ff_ffff), 26) * 4;
            if let Ok(target) = u64::try_from(target)
                && image.is_code(target)
                && sites.len() < MAX_CALL_SITES
            {
                sites.push(CallSite {
                    site: pc,
                    target,
                    args: [registers[0], registers[1], registers[2], registers[3]],
                });
            }
            for register in registers.iter_mut().take(19) {
                *register = None;
            }
            registers[30] = None;
        } else if insn & 0xfc00_0000 == 0x1400_0000
            || insn & 0xfffffc1f == 0xd65f_0000
            || insn & 0xfffffc1f == 0xd61f_0000
        {
            // B, RET, BR: a new block follows.
            registers = [None; 32];
        } else if insn & 0x0a00_0000 == 0x0800_0000 && insn & (1 << 22) == 0 {
            // Store without load: Rt is a source; writeback only changes Rn.
        } else {
            registers[rd] = None;
        }
        offset += 4;
    }
    sites
}

fn containing_function(starts: &[u64], address: u64) -> Option<u64> {
    let index = starts.partition_point(|&start| start <= address);
    starts.get(index.checked_sub(1)?).copied()
}

fn call_site_labels(image: &Image<'_>, sites: &[CallSite], symbols: &mut IbootSymbols) {
    let mut starts: Vec<u64> = sites.iter().map(|site| site.target).collect();
    starts.push(image.base);
    starts.sort_unstable();
    starts.dedup();
    let string_at = |value: Option<u64>, limit| value.and_then(|value| image.string(value, limit));

    // panic(__func__, fmt, ...)
    let mut panic_votes: HashMap<u64, Vec<(u64, String)>> = HashMap::new();
    let mut printf_votes: HashMap<u64, usize> = HashMap::new();
    let mut task_votes: HashMap<u64, Vec<(u64, String, u64)>> = HashMap::new();
    for site in sites {
        let first = string_at(site.args[0], 256);
        if let Some(name) = first.as_deref().filter(|text| is_identifier(text))
            && string_at(site.args[1], 512).is_some()
        {
            panic_votes
                .entry(site.target)
                .or_default()
                .push((site.site, name.to_owned()));
        }
        if first.as_deref().is_some_and(|text| text.contains('%')) {
            *printf_votes.entry(site.target).or_default() += 1;
        }
        if let Some(name) = first
            .as_deref()
            .filter(|text| (2..=24).contains(&text.len()))
            && let Some(routine) = site.args[1].filter(|&value| image.is_code(value))
        {
            task_votes
                .entry(site.target)
                .or_default()
                .push((site.site, name.to_owned(), routine));
        }
    }
    let panic = panic_votes
        .iter()
        .map(|(target, calls)| {
            let mut names: Vec<_> = calls.iter().map(|(_, name)| name.as_str()).collect();
            names.sort_unstable();
            names.dedup();
            (names.len(), *target)
        })
        .max();
    if let Some((distinct, target)) = panic
        && distinct >= 3
    {
        symbols.functions.push(Label {
            address: target,
            name: "panic".to_owned(),
            basis: "inferred",
            evidence: format!(
                "called with {distinct} distinct identifier strings (__func__) in x0 and a \
                 format string in x1"
            ),
        });
        let mut claims: BTreeMap<u64, BTreeMap<String, usize>> = BTreeMap::new();
        for (site, name) in &panic_votes[&target] {
            if let Some(start) = containing_function(&starts, *site) {
                *claims
                    .entry(start)
                    .or_default()
                    .entry(name.clone())
                    .or_default() += 1;
            }
        }
        for (start, names) in claims {
            let ambiguous = names.len() > 1;
            let (name, count) = names
                .into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0)))
                .unwrap();
            symbols.functions.push(Label {
                address: start,
                name,
                basis: "inferred",
                evidence: format!(
                    "{count} panic call(s) pass this __func__ string; the function start is the \
                     nearest preceding direct call target{}",
                    if ambiguous {
                        " (other names also claimed it)"
                    } else {
                        ""
                    }
                ),
            });
        }
    }
    let panic_target = panic
        .filter(|(distinct, _)| *distinct >= 3)
        .map(|entry| entry.1);
    if let Some((&target, &count)) = printf_votes
        .iter()
        .filter(|(target, _)| Some(**target) != panic_target)
        .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
        && count >= 5
    {
        symbols.functions.push(Label {
            address: target,
            name: "printf".to_owned(),
            basis: "inferred",
            evidence: format!("called {count} times with a %-format string in x0"),
        });
    }
    if let Some((&target, calls)) = task_votes
        .iter()
        .filter(|(target, _)| Some(**target) != panic_target)
        .max_by(|a, b| a.1.len().cmp(&b.1.len()).then(b.0.cmp(a.0)))
        && calls.len() >= 2
    {
        symbols.functions.push(Label {
            address: target,
            name: "task_create".to_owned(),
            basis: "inferred",
            evidence: format!(
                "called {} times with a short name string in x0 and a code address in x1",
                calls.len()
            ),
        });
        for (site, name, routine) in calls.iter().take(MAX_RECORDS) {
            symbols.tasks.push(Task {
                name: name.clone(),
                routine: *routine,
                call_site: *site,
            });
        }
    }
}

/// Classify small leaf loops among direct call targets.
fn shape_labels(image: &Image<'_>, sites: &[CallSite], symbols: &mut IbootSymbols) {
    let mut targets: Vec<u64> = sites.iter().map(|site| site.target).collect();
    targets.sort_unstable();
    targets.dedup();
    for &target in targets.iter().take(MAX_SHAPE_TARGETS) {
        let Some(offset) = image.offset(target) else {
            continue;
        };
        let mut byte_loads = 0;
        let mut loads = 0;
        let mut stores = 0;
        let mut zero_stores = 0;
        let mut zero_tests = 0;
        let mut backward = false;
        let mut leaf = true;
        let mut length = 0;
        let mut returns = false;
        for index in 0..48_u64 {
            let Some(insn) = image.word(offset as u64 + index * 4) else {
                break;
            };
            length += 1;
            if insn == 0xd65f_03c0 {
                returns = true;
                break;
            }
            if insn & 0xfc00_0000 == 0x9400_0000 {
                leaf = false;
                break;
            }
            // Loads/stores (register, immediate and pair forms).
            if insn & 0x0a00_0000 == 0x0800_0000 {
                let load = insn & (1 << 22) != 0;
                let size = insn >> 30;
                let pair = insn & 0x3a00_0000 == 0x2800_0000;
                if load {
                    loads += 1;
                    if size == 0 && !pair {
                        byte_loads += 1;
                    }
                } else {
                    stores += 1;
                    if insn & 31 == 31 || (pair && (insn >> 10) & 31 == 31) {
                        zero_stores += 1;
                    }
                }
            }
            // CBZ/CBNZ and conditional branches backwards form the loop.
            let (is_branch, displacement) = if insn & 0x7e00_0000 == 0x3400_0000 {
                zero_tests += 1;
                (true, sign_extend(u64::from((insn >> 5) & 0x7_ffff), 19))
            } else if insn & 0xff00_0010 == 0x5400_0000 {
                (true, sign_extend(u64::from((insn >> 5) & 0x7_ffff), 19))
            } else if insn & 0x7e00_0000 == 0x3600_0000 {
                (true, sign_extend(u64::from((insn >> 5) & 0x3fff), 14))
            } else {
                (false, 0)
            };
            if is_branch && displacement < 0 {
                backward = true;
            }
        }
        if !leaf || !returns || !backward || length < 3 {
            continue;
        }
        let (name, why) = if stores == 0 && loads > 0 && loads == byte_loads && zero_tests > 0 {
            (
                "strlen",
                "leaf loop of byte loads tested against zero, no stores",
            )
        } else if loads == 0 && stores > 0 && zero_stores == stores {
            (
                "bzero",
                "leaf loop storing only the zero register, no loads",
            )
        } else if loads == 0 && stores > 0 {
            ("memset", "leaf loop of stores without loads")
        } else if loads > 0 && stores > 0 && zero_tests == 0 && loads == stores {
            ("memcpy", "leaf loop pairing each load with a store")
        } else {
            continue;
        };
        symbols.functions.push(Label {
            address: target,
            name: name.to_owned(),
            basis: "inferred",
            evidence: format!("shape: {why} (low confidence)"),
        });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn put(image: &mut [u8], offset: usize, insn: u32) {
        image[offset..offset + 4].copy_from_slice(&insn.to_le_bytes());
    }

    fn adr(pc: u64, target: u64, rd: u32) -> u32 {
        let delta = (target as i64 - pc as i64) as u64 & 0x1f_ffff;
        0x1000_0000 | (((delta >> 2) as u32 & 0x7_ffff) << 5) | ((delta as u32 & 3) << 29) | rd
    }

    fn bl(pc: u64, target: u64) -> u32 {
        0x9400_0000 | (((target as i64 - pc as i64) / 4) as u32 & 0x03ff_ffff)
    }

    /// An AArch64 image at `base`: code in the first 0x4000 bytes, strings
    /// and tables after. Returns the image and the addresses of interest.
    pub(crate) fn sample(base: u64) -> (Vec<u8>, BTreeMap<&'static str, u64>) {
        let mut image = vec![0_u8; 0x8000];
        let code_end = 0x4000_u64;
        let mut strings = 0x4000_usize;
        let mut text = |image: &mut Vec<u8>, value: &str| -> u64 {
            let at = strings;
            image[at..at + value.len()].copy_from_slice(value.as_bytes());
            strings += value.len() + 1;
            base + at as u64
        };
        let mut at = BTreeMap::new();
        let names: Vec<u64> = ["help", "reset", "setenv"]
            .iter()
            .map(|n| text(&mut image, n))
            .collect();
        let help: Vec<u64> = ["list commands", "reboot", "set a variable"]
            .iter()
            .map(|n| text(&mut image, n))
            .collect();
        let env: Vec<u64> = ["auto-boot", "true", "boot-args", "", "debug-uarts", "3"]
            .iter()
            .map(|n| text(&mut image, n))
            .collect();
        let funcs: Vec<u64> = ["usb_init", "nvram_save", "image4_load"]
            .iter()
            .map(|n| text(&mut image, n))
            .collect();
        let format = text(&mut image, "assert failed %d");
        let tasks: Vec<u64> = ["idle", "uart reader"]
            .iter()
            .map(|n| text(&mut image, n))
            .collect();
        text(&mut image, "lib/env/env.c");
        // Command table at 0x6000, 24-byte records.
        for index in 0..3 {
            let record = 0x6000 + index * 24;
            image[record..record + 8].copy_from_slice(&names[index].to_le_bytes());
            image[record + 8..record + 16]
                .copy_from_slice(&(base + 0x3000 + 0x40 * index as u64).to_le_bytes());
            image[record + 16..record + 24].copy_from_slice(&help[index].to_le_bytes());
        }
        // Environment pairs at 0x6100.
        for (index, value) in env.iter().enumerate() {
            image[0x6100 + 8 * index..0x6108 + 8 * index].copy_from_slice(&value.to_le_bytes());
        }
        // strlen-shaped leaf at 0x2000: ldrb w9, [x8], #1 ; cbnz w9, -4 ; sub x0, x8, x0 ; ret
        put(&mut image, 0x2000, 0xaa00_03e8); // mov x8, x0
        put(&mut image, 0x2004, 0x3840_1509); // ldrb w9, [x8], #1
        put(&mut image, 0x2008, 0x35ff_ffe9); // cbnz w9, 0x2004
        put(&mut image, 0x200c, 0xcb00_0100); // sub x0, x8, x0
        put(&mut image, 0x2010, 0xd65f_03c0); // ret
        let panic = base + 0x2800;
        put(&mut image, 0x2800, 0xd65f_03c0);
        let create = base + 0x2900;
        put(&mut image, 0x2900, 0xd65f_03c0);
        // Three functions, each calling panic(__func__, fmt) and strlen.
        let mut pc = 0x100_u64;
        for (index, name) in funcs.iter().enumerate() {
            let start = pc;
            put(&mut image, pc as usize, 0xd503_201f); // nop (function start)
            pc += 4;
            put(&mut image, pc as usize, bl(base + pc, base + 0x2000));
            pc += 4;
            put(&mut image, pc as usize, adr(base + pc, *name, 0));
            pc += 4;
            put(&mut image, pc as usize, adr(base + pc, format, 1));
            pc += 4;
            put(&mut image, pc as usize, bl(base + pc, panic));
            pc += 4;
            put(&mut image, pc as usize, 0xd65f_03c0);
            pc += 4;
            at.insert(["f0", "f1", "f2"][index], base + start);
            // Make each function a call target so its start is known.
            put(
                &mut image,
                0x1000 + 4 * index,
                bl(base + 0x1000 + 4 * index as u64, base + start),
            );
        }
        // task_create("idle", routine) twice.
        let mut pc = 0x1100_u64;
        for (index, name) in tasks.iter().enumerate() {
            put(&mut image, pc as usize, adr(base + pc, *name, 0));
            pc += 4;
            put(
                &mut image,
                pc as usize,
                adr(base + pc, base + 0x3800 + 0x10 * index as u64, 1),
            );
            pc += 4;
            put(&mut image, pc as usize, bl(base + pc, create));
            pc += 4;
        }
        at.insert("panic", panic);
        at.insert("task_create", create);
        at.insert("strlen", base + 0x2000);
        at.insert("code_end", code_end);
        (image, at)
    }

    #[test]
    fn recognizes_tables_call_patterns_and_shapes() {
        let base = 0x8_0000_0000;
        let (image, at) = sample(base);
        let symbols = symbolicate(&image, RawArch::Aarch64, base, at["code_end"]);
        let commands: Vec<_> = symbols
            .commands
            .iter()
            .map(|c| (c.name.as_str(), c.handler))
            .collect();
        assert_eq!(
            commands,
            [
                ("help", base + 0x3000),
                ("reset", base + 0x3040),
                ("setenv", base + 0x3080)
            ]
        );
        assert_eq!(symbols.commands[0].help.as_deref(), Some("list commands"));
        let env: Vec<_> = symbols
            .env_defaults
            .iter()
            .map(|pair| (pair.name.as_str(), pair.value.as_str()))
            .collect();
        assert_eq!(
            env,
            [
                ("auto-boot", "true"),
                ("boot-args", ""),
                ("debug-uarts", "3")
            ]
        );
        let label = |name: &str| {
            symbols
                .functions
                .iter()
                .find(|label| label.name == name)
                .map(|label| label.address)
        };
        assert_eq!(label("panic"), Some(at["panic"]));
        assert_eq!(label("usb_init"), Some(at["f0"]));
        assert_eq!(label("nvram_save"), Some(at["f1"]));
        assert_eq!(label("image4_load"), Some(at["f2"]));
        assert_eq!(label("task_create"), Some(at["task_create"]));
        assert_eq!(label("strlen"), Some(at["strlen"]));
        assert_eq!(label("cmd_setenv"), Some(base + 0x3080));
        let tasks: Vec<_> = symbols
            .tasks
            .iter()
            .map(|task| (task.name.as_str(), task.routine))
            .collect();
        assert_eq!(
            tasks,
            [("idle", base + 0x3800), ("uart reader", base + 0x3810)]
        );
        assert!(
            symbols
                .functions
                .iter()
                .all(|label| label.basis == "inferred")
        );
        assert!(
            symbols
                .source_paths
                .iter()
                .any(|path| path.text == "lib/env/env.c")
        );
    }
}

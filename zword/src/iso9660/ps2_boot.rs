//! An observed PlayStation 2 boot declaration in the primary ISO 9660 tree.
//! SYSTEM.CNF is read as one logical block at most so declaration coordinates
//! are exact for both cooked images and supported raw sectors.

use std::io::{Read, Seek};

use serde::Serialize;

use super::{BLOCK_SIZE, DiscEntry, DiscStatus, Layout, seek_user_sector};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ps2BootStatus {
    Resolved,
    Malformed,
    Ambiguous,
    Unresolved,
    Unsupported,
    Failed,
}

#[derive(Debug, Serialize)]
pub struct BootDeclaration {
    pub file_offset: u64,
    pub cnf_offset: usize,
    /// The complete source line, including its line ending when present.
    pub bytes: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub struct Ps2Boot {
    pub status: Ps2BootStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_cnf: Option<DiscEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declaration: Option<BootDeclaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<DiscEntry>,
}

impl Ps2Boot {
    fn mark(&mut self, status: Ps2BootStatus, reason: &'static str) {
        self.status = status;
        self.reason = Some(reason);
    }
}

#[derive(Default)]
pub(super) struct Config {
    entry: Option<DiscEntry>,
    ambiguous: bool,
}

impl Config {
    pub(super) fn observe(&mut self, entry: &DiscEntry) {
        if entry.is_directory || !without_version(&entry.path).eq_ignore_ascii_case("/SYSTEM.CNF") {
            return;
        }
        if self.entry.is_none() {
            self.entry = Some(entry.clone());
        } else {
            self.ambiguous = true;
        }
    }

    pub(super) fn read(
        self,
        reader: &mut (impl Read + Seek),
        layout: Layout,
    ) -> Option<(Ps2Boot, Option<Lookup>)> {
        let mut boot = Ps2Boot {
            status: Ps2BootStatus::Unresolved,
            reason: None,
            system_cnf: self.entry,
            declaration: None,
            target: None,
        };
        if self.ambiguous {
            boot.system_cnf = None;
            boot.mark(
                Ps2BootStatus::Ambiguous,
                "multiple root SYSTEM.CNF records in the primary tree",
            );
            return Some((boot, None));
        }
        let config = boot.system_cnf.as_ref()?;
        if config.status != DiscStatus::Complete || config.xa_stream.is_some() {
            boot.mark(
                Ps2BootStatus::Unsupported,
                "SYSTEM.CNF does not have a supported logical extent",
            );
            return Some((boot, None));
        }
        if config.size == 0 {
            return None;
        }
        if config.size > BLOCK_SIZE as u64 {
            boot.mark(
                Ps2BootStatus::Unsupported,
                "SYSTEM.CNF exceeds the one-block boot configuration limit",
            );
            return Some((boot, None));
        }
        let mut block = [0; BLOCK_SIZE];
        let bytes = &mut block[..config.size as usize];
        if seek_user_sector(reader, layout, config.data_lba)
            .and_then(|()| reader.read_exact(bytes))
            .is_err()
        {
            boot.mark(Ps2BootStatus::Failed, "SYSTEM.CNF bytes could not be read");
            return Some((boot, None));
        }
        let base = config.data_file_offset;
        let mut lookup = None;
        let mut offset = 0;
        for line in bytes.split_inclusive(|&byte| byte == b'\n') {
            let line_offset = offset;
            offset += line.len();
            let line_content = line.trim_ascii();
            let key_end = line_content
                .iter()
                .position(|&byte| byte == b'=' || byte.is_ascii_whitespace())
                .unwrap_or(line_content.len());
            if !line_content[..key_end].eq_ignore_ascii_case(b"BOOT2") {
                continue;
            }
            if boot.declaration.is_some() {
                boot.mark(
                    Ps2BootStatus::Ambiguous,
                    "multiple BOOT2 declarations in SYSTEM.CNF",
                );
                return Some((boot, None));
            }
            boot.declaration = Some(BootDeclaration {
                file_offset: base + line_offset as u64,
                cnf_offset: line_offset,
                bytes: line.to_vec(),
            });
            let value = line_content[key_end..]
                .trim_ascii_start()
                .strip_prefix(b"=")
                .map(<[u8]>::trim_ascii);
            lookup = value.and_then(|value| match parse_target(value) {
                Ok(path) => Some(Lookup::new(path)),
                Err((status, reason)) => {
                    boot.mark(status, reason);
                    None
                }
            });
            if value.is_none() {
                boot.mark(Ps2BootStatus::Malformed, "BOOT2 is missing its assignment");
            }
        }
        boot.declaration.as_ref()?;
        Some((boot, lookup))
    }
}

fn parse_target(value: &[u8]) -> Result<String, (Ps2BootStatus, &'static str)> {
    let malformed = (
        Ps2BootStatus::Malformed,
        "BOOT2 does not contain a plain ISO file path",
    );
    let value = std::str::from_utf8(value).map_err(|_| malformed)?;
    let (device, path) = value.split_once(':').ok_or(malformed)?;
    if !device.eq_ignore_ascii_case("cdrom0") {
        return Err((
            Ps2BootStatus::Unsupported,
            "BOOT2 device is outside the supported cdrom0 primary tree",
        ));
    }
    let path = path.strip_prefix(['\\', '/']).unwrap_or(path);
    let mut components = path.split(['\\', '/']).peekable();
    let mut normalized = String::with_capacity(path.len() + 1);
    while let Some(component) = components.next() {
        let name = if components.peek().is_none() {
            without_version(component)
        } else {
            component
        };
        if name.is_empty()
            || matches!(name, "." | "..")
            || name.trim() != name
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-_ ".contains(&byte))
        {
            return Err(malformed);
        }
        normalized.push('/');
        normalized.push_str(component);
    }
    Ok(normalized)
}

fn without_version(path: &str) -> &str {
    path.rsplit_once(';')
        .filter(|(_, suffix)| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
        .map_or(path, |(base, _)| base)
}

pub(super) struct Lookup {
    path: String,
    has_version: bool,
    entry: Option<DiscEntry>,
    ambiguous: bool,
    blocked: bool,
}

impl Lookup {
    fn new(path: String) -> Self {
        Self {
            has_version: without_version(&path).len() != path.len(),
            path,
            entry: None,
            ambiguous: false,
            blocked: false,
        }
    }

    pub(super) fn observe(&mut self, entry: &DiscEntry) {
        if entry.is_directory
            && entry.status != DiscStatus::Complete
            && self.path.as_bytes().get(entry.path.len()) == Some(&b'/')
            && self.path.as_bytes()[..entry.path.len()].eq_ignore_ascii_case(entry.path.as_bytes())
        {
            self.blocked = true;
        }
        let path = if self.has_version {
            &entry.path
        } else {
            without_version(&entry.path)
        };
        if path.eq_ignore_ascii_case(&self.path) {
            if self.entry.is_none() {
                self.entry = Some(entry.clone());
            } else {
                self.ambiguous = true;
            }
        }
    }

    pub(super) fn finish(self, boot: &mut Ps2Boot, scan_failed: bool) {
        if scan_failed {
            boot.mark(
                Ps2BootStatus::Failed,
                "the primary directory traversal failed during boot target resolution",
            );
        } else if self.ambiguous {
            boot.mark(
                Ps2BootStatus::Ambiguous,
                "BOOT2 matches multiple records in the primary tree",
            );
        } else if self.blocked {
            boot.mark(
                Ps2BootStatus::Unsupported,
                "BOOT2 lookup depends on an unreadable directory extent",
            );
        } else if let Some(entry) = self.entry {
            if entry.is_directory
                || entry.status != DiscStatus::Complete
                || entry.xa_stream.is_some()
            {
                boot.mark(
                    Ps2BootStatus::Unsupported,
                    "BOOT2 target does not have a supported logical file extent",
                );
            } else {
                boot.status = Ps2BootStatus::Resolved;
                boot.target = Some(entry);
            }
        } else {
            boot.mark(
                Ps2BootStatus::Unresolved,
                "BOOT2 matches no file in the primary tree",
            );
        }
    }
}

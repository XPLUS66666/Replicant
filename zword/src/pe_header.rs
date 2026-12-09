//! Observed PE/COFF header identity: machine, characteristics, subsystem,
//! DllCharacteristics, versions, checksum, TLS, load configuration, debug
//! directory, certificate table bounds, overlay, rich header, CLI header and
//! resource counts, plus a file role and entry-point names that are labelled
//! inferred (see [`entry_names`]).
//!
//! Every read is bounded and validated against the file: a field that cannot
//! be read is absent and the report's `status` is `partial` with a
//! diagnostic. Nothing here decodes the certificate table or validates a
//! signature; it reports where the table is and its entry headers only.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};

use crate::pe_resources::ReadAt;

pub mod entry_names;
pub mod legacy;
#[cfg(test)]
mod tests;

pub use entry_names::EntryName;

/// Bytes of the file read for the DOS, COFF, optional and section headers.
const MAX_HEADER_BYTES: u64 = 64 * 1024;
const MAX_SECTIONS: usize = 96;
const MAX_TLS_CALLBACKS: usize = 64;
const MAX_DEBUG_ENTRIES: usize = 64;
const MAX_CERTIFICATES: usize = 16;
const MAX_RICH_ENTRIES: usize = 128;
const MAX_PATH_BYTES: usize = 1024;
/// The checksum and the overlay digest stream the file; past this they are
/// reported as not computed rather than read without bound.
const MAX_STREAMED_BYTES: u64 = 1 << 30;
/// Resource section bytes read for the resource counts.
const MAX_RESOURCE_SECTION_BYTES: u64 = 64 << 20;

pub const DIRECTORY_NAMES: [&str; 16] = [
    "export",
    "import",
    "resource",
    "exception",
    "certificate",
    "base_relocation",
    "debug",
    "architecture",
    "global_pointer",
    "tls",
    "load_config",
    "bound_import",
    "iat",
    "delay_import",
    "clr_runtime_header",
    "reserved",
];

#[derive(Debug, Clone, Serialize)]
pub struct Flag {
    pub value: String,
    pub names: Vec<&'static str>,
}

fn flags(value: u32, table: &[(u32, &'static str)]) -> Flag {
    Flag {
        value: format!("0x{value:x}"),
        names: table
            .iter()
            .filter(|(bit, _)| value & bit != 0)
            .map(|(_, name)| *name)
            .collect(),
    }
}

const CHARACTERISTICS: [(u32, &str); 15] = [
    (0x0001, "relocs_stripped"),
    (0x0002, "executable_image"),
    (0x0004, "line_nums_stripped"),
    (0x0008, "local_syms_stripped"),
    (0x0010, "aggressive_ws_trim"),
    (0x0020, "large_address_aware"),
    (0x0080, "bytes_reversed_lo"),
    (0x0100, "32bit_machine"),
    (0x0200, "debug_stripped"),
    (0x0400, "removable_run_from_swap"),
    (0x0800, "net_run_from_swap"),
    (0x1000, "system"),
    (0x2000, "dll"),
    (0x4000, "up_system_only"),
    (0x8000, "bytes_reversed_hi"),
];

const DLL_CHARACTERISTICS: [(u32, &str); 11] = [
    (0x0020, "high_entropy_va"),
    (0x0040, "dynamic_base"),
    (0x0080, "force_integrity"),
    (0x0100, "nx_compat"),
    (0x0200, "no_isolation"),
    (0x0400, "no_seh"),
    (0x0800, "no_bind"),
    (0x1000, "appcontainer"),
    (0x2000, "wdm_driver"),
    (0x4000, "guard_cf"),
    (0x8000, "terminal_server_aware"),
];

const GUARD_FLAGS: [(u32, &str); 15] = [
    (0x0000_0100, "cf_instrumented"),
    (0x0000_0200, "cfw_instrumented"),
    (0x0000_0400, "cf_function_table_present"),
    (0x0000_0800, "security_cookie_unused"),
    (0x0000_1000, "protect_delayload_iat"),
    (0x0000_2000, "delayload_iat_in_its_own_section"),
    (0x0000_4000, "cf_export_suppression_info_present"),
    (0x0000_8000, "cf_enable_export_suppression"),
    (0x0001_0000, "cf_longjump_table_present"),
    (0x0002_0000, "rf_instrumented"),
    (0x0004_0000, "rf_enable"),
    (0x0008_0000, "rf_strict"),
    (0x0010_0000, "retpoline_present"),
    (0x0040_0000, "eh_continuation_table_present"),
    (0x0080_0000, "xfg_enabled"),
];

const CLR_FLAGS: [(u32, &str); 7] = [
    (0x0000_0001, "il_only"),
    (0x0000_0002, "32bit_required"),
    (0x0000_0004, "il_library"),
    (0x0000_0008, "strong_name_signed"),
    (0x0000_0010, "native_entrypoint"),
    (0x0001_0000, "track_debug_data"),
    (0x0002_0000, "32bit_preferred"),
];

const EX_DLL_CHARACTERISTICS: [(u32, &str); 6] = [
    (0x01, "cet_compat"),
    (0x02, "cet_compat_strict_mode"),
    (0x04, "cet_set_context_ip_validation_relaxed_mode"),
    (0x08, "cet_dynamic_apis_allow_in_proc"),
    (0x40, "forward_cfi_compat"),
    (0x80, "hotpatch_compatible"),
];

pub fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x0000 => "unknown",
        0x014c => "i386",
        0x0166 => "mips_r4000",
        0x0169 => "mips_wce_v2",
        0x01a2 => "sh3",
        0x01a6 => "sh4",
        0x01c0 => "arm",
        0x01c2 => "thumb",
        0x01c4 => "armnt",
        0x01f0 => "powerpc",
        0x0200 => "ia64",
        0x0ebc => "ebc",
        0x5032 => "riscv32",
        0x5064 => "riscv64",
        0x6232 => "loongarch32",
        0x6264 => "loongarch64",
        0x8664 => "x86_64",
        0xa641 => "arm64ec",
        0xa64e => "arm64x",
        0xaa64 => "arm64",
        _ => "other",
    }
}

pub fn subsystem_name(subsystem: u16) -> &'static str {
    match subsystem {
        0 => "unknown",
        1 => "native",
        2 => "windows_gui",
        3 => "windows_cui",
        5 => "os2_cui",
        7 => "posix_cui",
        8 => "native_windows",
        9 => "windows_ce_gui",
        10 => "efi_application",
        11 => "efi_boot_service_driver",
        12 => "efi_runtime_driver",
        13 => "efi_rom",
        14 => "xbox",
        16 => "windows_boot_application",
        _ => "other",
    }
}

fn debug_type_name(kind: u32) -> &'static str {
    match kind {
        0 => "unknown",
        1 => "coff",
        2 => "codeview",
        3 => "fpo",
        4 => "misc",
        5 => "exception",
        6 => "fixup",
        7 => "omap_to_src",
        8 => "omap_from_src",
        9 => "borland",
        10 => "reserved10",
        11 => "clsid",
        12 => "vc_feature",
        13 => "pogo",
        14 => "iltcg",
        15 => "mpx",
        16 => "repro",
        17 => "embedded_portable_pdb",
        18 => "spgo",
        19 => "pdb_checksum",
        20 => "ex_dllcharacteristics",
        _ => "other",
    }
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// One section header as observed, with the file-backed bytes it holds.
#[derive(Debug, Clone, Serialize)]
pub struct SectionHeader {
    pub name: String,
    pub rva: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    /// Raw bytes actually present in the file.
    pub file_backed: u32,
    pub characteristics: String,
    pub executable: bool,
}

/// The address layout the other readers map RVAs with.
#[derive(Debug, Clone, Default)]
pub struct Layout {
    pub pe32_plus: bool,
    pub machine: u16,
    pub image_base: u64,
    pub entry_rva: u32,
    pub dll: bool,
    pub subsystem: u16,
    pub size_of_headers: u32,
    pub file_size: u64,
    pub sections: Vec<SectionHeader>,
    pub directories: Vec<(u32, u32)>,
}

impl Layout {
    /// File offset and the file-backed bytes available from an RVA.
    pub fn map(&self, rva: u32) -> Option<(u64, u64)> {
        let rva64 = u64::from(rva);
        for section in &self.sections {
            let start = u64::from(section.rva);
            let span = u64::from(section.virtual_size.max(section.raw_size));
            if rva64 >= start && rva64 < start + span {
                let delta = rva64 - start;
                return (delta < u64::from(section.file_backed)).then(|| {
                    (
                        u64::from(section.raw_offset) + delta,
                        u64::from(section.file_backed) - delta,
                    )
                });
            }
        }
        let headers = u64::from(self.size_of_headers).min(self.file_size);
        (rva64 < headers).then(|| (rva64, headers - rva64))
    }

    pub fn rva_of(&self, va: u64) -> Option<u32> {
        va.checked_sub(self.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
    }

    /// The section an RVA lies in, by virtual extent.
    pub fn section_of(&self, rva: u32) -> Option<&SectionHeader> {
        self.sections.iter().find(|section| {
            let start = u64::from(section.rva);
            let span = u64::from(section.virtual_size.max(section.raw_size));
            u64::from(rva) >= start && u64::from(rva) < start + span
        })
    }

    pub fn executable_rva(&self, rva: u32) -> bool {
        self.section_of(rva)
            .is_some_and(|section| section.executable)
    }

    pub fn directory(&self, index: usize) -> Option<(u32, u32)> {
        self.directories
            .get(index)
            .copied()
            .filter(|&(rva, size)| rva != 0 || size != 0)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Versions {
    pub linker: String,
    pub operating_system: String,
    pub image: String,
    pub subsystem: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Checksum {
    pub stored: String,
    /// The PE checksum of the file as read, or `None` when not computed.
    pub computed: Option<String>,
    pub matches: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Security {
    pub aslr: bool,
    pub high_entropy_va: bool,
    pub nx: bool,
    pub cfg: bool,
    pub force_integrity: bool,
    pub no_seh: bool,
    pub appcontainer: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DataDirectory {
    pub index: usize,
    pub name: &'static str,
    pub rva: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsCallback {
    pub address: String,
    pub in_executable_section: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Tls {
    pub status: &'static str,
    pub raw_data_start: String,
    pub raw_data_end: String,
    pub index_address: String,
    pub callbacks_address: String,
    pub callbacks: Vec<TlsCallback>,
    pub callbacks_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadConfig {
    pub status: &'static str,
    /// The structure's own Size field.
    pub size: u32,
    /// Bytes of the structure read (bounded by Size, the directory and the file).
    pub bytes_read: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_cookie: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub se_handler_table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub se_handler_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_cf_check_function_pointer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_cf_dispatch_function_pointer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_cf_function_table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_cf_function_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_flags: Option<Flag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chpe_metadata_pointer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DebugEntry {
    #[serde(rename = "type")]
    pub kind: u32,
    pub type_name: &'static str,
    pub size: u32,
    pub rva: u32,
    pub file_offset: u32,
    pub timestamp: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CodeView {
    /// `RSDS` (PDB 7.0) or `NB10` (PDB 2.0).
    pub format: &'static str,
    pub pdb_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    pub age: u32,
    pub path_truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Debug {
    pub status: &'static str,
    pub entries: Vec<DebugEntry>,
    pub entries_truncated: bool,
    pub codeview: Option<CodeView>,
    pub pogo: bool,
    pub repro: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ex_dll_characteristics: Option<Flag>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertificateEntry {
    pub file_offset: u64,
    pub length: u32,
    pub revision: String,
    #[serde(rename = "type")]
    pub kind: u16,
    pub type_name: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Certificates {
    /// `complete` when the table lies in the file and its entry headers walk
    /// to its end; `partial` or `failed` otherwise.
    pub status: &'static str,
    /// The certificate data directory holds a file offset, not an RVA.
    pub file_offset: u32,
    pub size: u32,
    pub within_file: bool,
    pub at_end_of_file: bool,
    pub entries: Vec<CertificateEntry>,
    pub note: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Overlay {
    pub file_offset: u64,
    pub size: u64,
    pub sha256: Option<String>,
    pub contains_certificate_table: bool,
    pub size_excluding_certificate_table: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RichEntry {
    pub product_id: u16,
    pub build: u16,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Rich {
    pub status: &'static str,
    pub file_offset: u64,
    pub key: String,
    pub checksum_valid: bool,
    pub entries: Vec<RichEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Clr {
    pub status: &'static str,
    pub header_size: u32,
    pub runtime_version: String,
    pub flags: Flag,
    pub entry_point_token: String,
    pub metadata_rva: u32,
    pub metadata_size: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Resources {
    pub state: crate::pe_resources::State,
    pub total: usize,
    pub counts: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Role {
    pub value: &'static str,
    pub confidence: &'static str,
    pub basis: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Optional {
    pub magic: &'static str,
    pub image_base: String,
    pub entry_rva: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub subsystem: u16,
    pub subsystem_name: &'static str,
    pub dll_characteristics: Flag,
    pub number_of_rva_and_sizes: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Coff {
    pub machine: String,
    pub machine_name: &'static str,
    pub number_of_sections: u16,
    pub timestamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub characteristics: Flag,
}

/// Everything read from a PE image's headers and directories. The fields are
/// observed values except `role` and `entry_points`, which are inferred and
/// say so.
#[derive(Debug, Clone, Serialize)]
pub struct PeHeaderReport {
    /// `complete`, `partial` (a table could not be read in full) or
    /// `failed` (the headers themselves are malformed).
    pub status: &'static str,
    pub diagnostics: Vec<String>,
    pub file_size: u64,
    pub e_lfanew: u32,
    pub coff: Option<Coff>,
    pub optional: Option<Optional>,
    pub versions: Option<Versions>,
    pub security: Option<Security>,
    pub checksum: Option<Checksum>,
    pub data_directories: Vec<DataDirectory>,
    pub sections: Vec<SectionHeader>,
    pub tls: Option<Tls>,
    pub load_config: Option<LoadConfig>,
    pub debug: Option<Debug>,
    pub certificates: Option<Certificates>,
    pub overlay: Option<Overlay>,
    pub rich: Option<Rich>,
    pub clr: Option<Clr>,
    pub resources: Option<Resources>,
    pub role: Option<Role>,
    pub entry_points: Vec<EntryName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_naming_note: Option<String>,
    #[serde(skip)]
    pub layout: Option<Layout>,
    /// COFF symbols in the entry-name vocabulary, as (name, VA).
    #[serde(skip)]
    pub coff_symbols: Vec<(String, u64)>,
}

impl PeHeaderReport {
    fn new(file_size: u64) -> Self {
        Self {
            status: "complete",
            diagnostics: Vec::new(),
            file_size,
            e_lfanew: 0,
            coff: None,
            optional: None,
            versions: None,
            security: None,
            checksum: None,
            data_directories: Vec::new(),
            sections: Vec::new(),
            tls: None,
            load_config: None,
            debug: None,
            certificates: None,
            overlay: None,
            rich: None,
            clr: None,
            resources: None,
            role: None,
            entry_points: Vec::new(),
            entry_naming_note: None,
            layout: None,
            coff_symbols: Vec::new(),
        }
    }

    fn partial(&mut self, message: impl Into<String>) {
        if self.status == "complete" {
            self.status = "partial";
        }
        if self.diagnostics.len() < 32 {
            self.diagnostics.push(message.into());
        }
    }

    fn failed(&mut self, message: impl Into<String>) {
        self.status = "failed";
        if self.diagnostics.len() < 32 {
            self.diagnostics.push(message.into());
        }
    }

    /// The compact form `inspect` prints by default: identity, protections,
    /// debug identity, signature and overlay bounds, counts. `detail` prints
    /// the whole report.
    pub fn summary(&self) -> Value {
        let mut out = json!({
            "status": self.status,
            "detail": "summary; pass --pe-detail (CLI) or include_headers true (MCP) for every field",
        });
        if !self.diagnostics.is_empty() {
            out["diagnostics"] = json!(self.diagnostics);
        }
        if let Some(coff) = &self.coff {
            out["machine"] = json!(format!("{} ({})", coff.machine, coff.machine_name));
            out["timestamp"] = json!(coff.timestamp);
            out["characteristics"] = json!(coff.characteristics);
        }
        if let Some(optional) = &self.optional {
            out["magic"] = json!(optional.magic);
            out["subsystem"] = json!(optional.subsystem_name);
            out["dll_characteristics"] = json!(optional.dll_characteristics);
        }
        if let Some(role) = &self.role {
            out["role"] = json!(role);
        }
        if let Some(versions) = &self.versions {
            out["linker_version"] = json!(versions.linker);
            out["subsystem_version"] = json!(versions.subsystem);
        }
        if let Some(checksum) = &self.checksum {
            out["checksum"] = json!({
                "stored": checksum.stored,
                "computed": checksum.computed,
                "matches": checksum.matches,
            });
        }
        if let Some(tls) = &self.tls {
            out["tls_callbacks"] = json!(tls.callbacks.len());
        }
        if let Some(config) = &self.load_config {
            let mut compact = json!({"status": config.status});
            for (key, value) in [
                ("security_cookie", &config.security_cookie),
                ("chpe_metadata_pointer", &config.chpe_metadata_pointer),
            ] {
                if let Some(value) = value {
                    compact[key] = json!(value);
                }
            }
            if let Some(count) = config.guard_cf_function_count {
                compact["guard_cf_function_count"] = json!(count);
            }
            if let Some(count) = config.se_handler_count {
                compact["se_handler_count"] = json!(count);
            }
            if let Some(guard) = &config.guard_flags {
                compact["guard_flags"] = json!(guard.value);
            }
            out["load_config"] = compact;
        }
        if let Some(debug) = &self.debug {
            out["debug"] = json!({
                "types": debug.entries.iter().map(|entry| entry.type_name).collect::<Vec<_>>(),
                "codeview": debug.codeview,
                "repro": debug.repro,
            });
        }
        if let Some(certificates) = &self.certificates {
            out["certificates"] = json!({
                "status": certificates.status,
                "file_offset": certificates.file_offset,
                "size": certificates.size,
                "entries": certificates.entries.len(),
            });
        }
        if let Some(overlay) = &self.overlay {
            out["overlay"] = json!({
                "file_offset": overlay.file_offset,
                "size": overlay.size,
                "sha256": overlay.sha256,
                "contains_certificate_table": overlay.contains_certificate_table,
            });
        }
        if let Some(rich) = &self.rich {
            out["rich_entries"] = json!(rich.entries.len());
        }
        if let Some(clr) = &self.clr {
            out["clr"] = json!({
                "runtime_version": clr.runtime_version,
                "metadata_version": clr.metadata_version,
                "flags": clr.flags.names,
            });
        }
        if let Some(resources) = &self.resources {
            out["resources"] = json!({"state": resources.state, "total": resources.total});
        }
        out["entry_points"] = json!(
            self.entry_points
                .iter()
                .take(16)
                .map(EntryName::compact)
                .collect::<Vec<_>>()
        );
        if self.entry_points.len() > 16 {
            out["entry_points_total"] = json!(self.entry_points.len());
        }
        if let Some(note) = &self.entry_naming_note {
            out["entry_naming_note"] = json!(note);
        }
        out
    }
}

/// The report as an `inspect` answer prints it: the summary by default, the
/// whole report with `detail`.
pub fn shape(report: &PeHeaderReport, detail: bool) -> Value {
    if detail {
        serde_json::to_value(report).unwrap_or(Value::Null)
    } else {
        report.summary()
    }
}

struct Source<'a, R: ReadAt> {
    inner: &'a mut R,
    size: u64,
}

impl<R: ReadAt> Source<'_, R> {
    /// `len` bytes at `offset`, or `None` when they lie past the end.
    fn bytes(&mut self, offset: u64, len: usize) -> io::Result<Option<Vec<u8>>> {
        let Some(end) = offset.checked_add(len as u64) else {
            return Ok(None);
        };
        if end > self.size {
            return Ok(None);
        }
        let mut buffer = vec![0; len];
        self.inner.read_exact_at(offset, &mut buffer)?;
        Ok(Some(buffer))
    }

    /// Up to `len` bytes at `offset`, cut at the end of the file.
    fn bytes_upto(&mut self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let available = self.size.saturating_sub(offset).min(len as u64) as usize;
        Ok(self.bytes(offset, available)?.unwrap_or_default())
    }
}

/// Read the report of a PE file. I/O failures are errors; anything about the
/// file's contents is a state of the report.
pub fn read(path: &Path) -> Result<PeHeaderReport> {
    read_with(path, true)
}

/// As [`read`] without the whole-file work: no checksum, no overlay digest
/// and no resource counts. The role and entry names are the same.
pub fn read_light(path: &Path) -> Result<PeHeaderReport> {
    read_with(path, false)
}

fn read_with(path: &Path, full: bool) -> Result<PeHeaderReport> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut report = parse_with(&mut file, full).context("reading PE headers")?;
    let Some(layout) = report.layout.clone() else {
        return Ok(report);
    };
    if full {
        report.resources = Some(resources(path)?);
    }
    report.coff_symbols = entry_names::coff_symbols(&mut file, &report).unwrap_or_default();
    let mut imports = entry_names::Imports::default();
    imports.read_with_base(path, layout.image_base);
    if let Some(note) = &imports.note {
        report.partial(format!("imports for role and entry naming: {note}"));
    }
    report.role = role(&report, &imports);
    let exports = entry_names::read_exports(path);
    let mut code = |va: u64, len: usize| code_bytes(&mut file, &layout, va, len);
    let naming = entry_names::name_entries(&report, &imports, &exports, &mut code);
    report.entry_points = naming.names;
    report.entry_naming_note = naming.note;
    Ok(report)
}

/// File-backed bytes of an executable section at a preferred VA.
fn code_bytes(file: &mut File, layout: &Layout, va: u64, len: usize) -> Option<Vec<u8>> {
    let rva = layout.rva_of(va)?;
    if !layout.executable_rva(rva) {
        return None;
    }
    let (offset, available) = layout.map(rva)?;
    let len = available.min(len as u64) as usize;
    let mut buffer = vec![0; len];
    file.seek(SeekFrom::Start(offset)).ok()?;
    file.read_exact(&mut buffer).ok()?;
    Some(buffer)
}

fn resources(path: &Path) -> Result<Resources> {
    let limits = crate::pe_resources::Limits {
        max_section_bytes: MAX_RESOURCE_SECTION_BYTES,
        ..Default::default()
    };
    let reader = crate::pe_resources::ResourceReader::open(path, limits)?;
    let tree = reader.tree;
    Ok(Resources {
        state: tree.state,
        total: tree.entries.len(),
        counts: tree.counts(),
        diagnostics: tree.diagnostics.into_iter().take(8).collect(),
    })
}

/// The file role, inferred from observed header fields (and, for a native
/// image, the libraries it imports).
fn role(report: &PeHeaderReport, imports: &entry_names::Imports) -> Option<Role> {
    let optional = report.optional.as_ref()?;
    let coff = report.coff.as_ref()?;
    let layout = report.layout.as_ref()?;
    let dll = layout.dll;
    let subsystem = optional.subsystem;
    let role = |value, basis: String| {
        Some(Role {
            value,
            confidence: "inferred",
            basis,
        })
    };
    let has_exec = layout.sections.iter().any(|section| section.executable);
    if !has_exec && layout.entry_rva == 0 && layout.directory(14).is_none() {
        if layout.directory(2).is_some() {
            return role(
                "resource_only",
                "no executable section, no entry point, no CLI header, and a resource directory"
                    .into(),
            );
        }
        return role(
            "no_code",
            "no executable section, no entry point, no CLI header and no resources".into(),
        );
    }
    if report.clr.is_some() || layout.directory(14).is_some() {
        return role(
            "dotnet_assembly",
            "data directory 14 (CLI header) is present".into(),
        );
    }
    if report
        .load_config
        .as_ref()
        .and_then(|config| config.chpe_metadata_pointer.as_deref())
        .is_some_and(|pointer| pointer != "0x0")
    {
        return role(
            "arm64x_hybrid",
            format!(
                "the load configuration's CHPE metadata pointer is set (machine {})",
                coff.machine_name
            ),
        );
    }
    let subsystem_name = optional.subsystem_name;
    match subsystem {
        10 => role(
            "efi_application",
            format!("subsystem {subsystem} ({subsystem_name})"),
        ),
        11 | 12 => role(
            "efi_driver",
            format!("subsystem {subsystem} ({subsystem_name})"),
        ),
        13 => role(
            "efi_rom",
            format!("subsystem {subsystem} ({subsystem_name})"),
        ),
        16 => role(
            "boot_application",
            format!("subsystem {subsystem} ({subsystem_name}): loaded by the Windows boot manager"),
        ),
        1 => {
            let kernel = imports.libraries.iter().any(|library| {
                matches!(
                    library.to_ascii_lowercase().as_str(),
                    "ntoskrnl.exe"
                        | "hal.dll"
                        | "fltmgr.sys"
                        | "wdfldr.sys"
                        | "ndis.sys"
                        | "ksecdd.sys"
                        | "cng.sys"
                        | "clfs.sys"
                        | "ci.dll"
                        | "storport.sys"
                        | "classpnp.sys"
                        | "wmilib.sys"
                        | "portcls.sys"
                        | "ks.sys"
                        | "tbs.sys"
                        | "msrpc.sys"
                        | "netio.sys"
                        | "volmgr.sys"
                ) || library.to_ascii_lowercase().ends_with(".sys")
            });
            let user = imports
                .libraries
                .iter()
                .any(|library| library.eq_ignore_ascii_case("ntdll.dll"));
            if user && !kernel {
                role(
                    if dll {
                        "native_dll"
                    } else {
                        "native_application"
                    },
                    "subsystem 1 (native) importing ntdll.dll and no kernel module".into(),
                )
            } else {
                role(
                    "kernel_driver",
                    format!(
                        "subsystem 1 (native){}",
                        if kernel {
                            " importing a kernel module"
                        } else if imports.libraries.is_empty() {
                            " with no imports"
                        } else {
                            ""
                        }
                    ),
                )
            }
        }
        _ if dll => role(
            "dll",
            format!("IMAGE_FILE_DLL is set; subsystem {subsystem} ({subsystem_name})"),
        ),
        _ => role(
            "application",
            format!("IMAGE_FILE_DLL is clear; subsystem {subsystem} ({subsystem_name})"),
        ),
    }
}

/// Parse the headers and directories of a PE image from any random-access
/// source.
pub fn parse<R: ReadAt>(source: &mut R) -> io::Result<PeHeaderReport> {
    parse_with(source, true)
}

fn parse_with<R: ReadAt>(source: &mut R, full: bool) -> io::Result<PeHeaderReport> {
    let size = source.size();
    let mut source = Source {
        inner: source,
        size,
    };
    let mut report = PeHeaderReport::new(size);
    let head = source.bytes_upto(0, MAX_HEADER_BYTES as usize)?;
    if head.get(..2) != Some(b"MZ") {
        report.failed("no MZ header: not a PE image");
        return Ok(report);
    }
    let Some(pe) = u32_at(&head, 0x3c) else {
        report.failed("truncated DOS header");
        return Ok(report);
    };
    report.e_lfanew = pe;
    let pe = pe as usize;
    if head.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0") {
        report.failed(format!(
            "no PE signature at e_lfanew 0x{pe:x} within the first {} bytes",
            head.len()
        ));
        return Ok(report);
    }
    let (Some(machine), Some(count), Some(timestamp), Some(symbols), Some(symbol_count)) = (
        u16_at(&head, pe + 4),
        u16_at(&head, pe + 6),
        u32_at(&head, pe + 8),
        u32_at(&head, pe + 12),
        u32_at(&head, pe + 16),
    ) else {
        report.failed("truncated COFF header");
        return Ok(report);
    };
    let (Some(optional_size), Some(characteristics)) =
        (u16_at(&head, pe + 20), u16_at(&head, pe + 22))
    else {
        report.failed("truncated COFF header");
        return Ok(report);
    };
    report.coff = Some(Coff {
        machine: format!("0x{machine:04x}"),
        machine_name: machine_name(machine),
        number_of_sections: count,
        timestamp,
        pointer_to_symbol_table: symbols,
        number_of_symbols: symbol_count,
        characteristics: flags(u32::from(characteristics), &CHARACTERISTICS),
    });
    let optional = pe + 24;
    let optional_size = usize::from(optional_size);
    let Some(magic) = u16_at(&head, optional) else {
        report.failed("truncated optional header");
        return Ok(report);
    };
    let (pe32_plus, directories_at) = match magic {
        0x10b => (false, 96),
        0x20b => (true, 112),
        _ => {
            report.failed(format!(
                "optional header magic 0x{magic:x} is neither PE32 (0x10b) nor PE32+ (0x20b)"
            ));
            return Ok(report);
        }
    };
    if optional_size < directories_at || optional + optional_size > head.len() {
        report.failed(format!(
            "optional header size {optional_size} is too small for its magic or runs past the \
             headers read"
        ));
        return Ok(report);
    }
    let byte = |at: usize| head.get(optional + at).copied().unwrap_or(0);
    let word = |at: usize| u16_at(&head, optional + at).unwrap_or(0);
    let dword = |at: usize| u32_at(&head, optional + at).unwrap_or(0);
    let image_base = if pe32_plus {
        u64_at(&head, optional + 24).unwrap_or(0)
    } else {
        u64::from(dword(28))
    };
    let subsystem = word(68);
    let dll_characteristics = word(70);
    let rva_count = dword(directories_at - 4);
    let directory_count = (rva_count as usize).min((optional_size - directories_at) / 8);
    if rva_count as usize > directory_count {
        report.partial(format!(
            "NumberOfRvaAndSizes {rva_count} exceeds the {directory_count} directories the \
             optional header holds"
        ));
    }
    let directories: Vec<(u32, u32)> = (0..directory_count.min(16))
        .map(|index| {
            let at = optional + directories_at + index * 8;
            (
                u32_at(&head, at).unwrap_or(0),
                u32_at(&head, at + 4).unwrap_or(0),
            )
        })
        .collect();
    let size_of_headers = dword(60);
    report.optional = Some(Optional {
        magic: if pe32_plus { "pe32+" } else { "pe32" },
        image_base: hex(image_base),
        entry_rva: dword(16),
        section_alignment: dword(32),
        file_alignment: dword(36),
        size_of_image: dword(56),
        size_of_headers,
        subsystem,
        subsystem_name: subsystem_name(subsystem),
        dll_characteristics: flags(u32::from(dll_characteristics), &DLL_CHARACTERISTICS),
        number_of_rva_and_sizes: rva_count,
    });
    report.versions = Some(Versions {
        linker: format!("{}.{}", byte(2), byte(3)),
        operating_system: format!("{}.{}", word(40), word(42)),
        image: format!("{}.{}", word(44), word(46)),
        subsystem: format!("{}.{}", word(48), word(50)),
    });
    let has = |bit: u16| dll_characteristics & bit != 0;
    report.security = Some(Security {
        aslr: has(0x40),
        high_entropy_va: has(0x20),
        nx: has(0x100),
        cfg: has(0x4000),
        force_integrity: has(0x80),
        no_seh: has(0x400),
        appcontainer: has(0x1000),
    });
    report.data_directories = directories
        .iter()
        .enumerate()
        .filter(|(_, (rva, size))| *rva != 0 || *size != 0)
        .map(|(index, &(rva, size))| DataDirectory {
            index,
            name: DIRECTORY_NAMES[index],
            rva,
            size,
        })
        .collect();
    // Sections.
    let count = usize::from(count);
    let table = optional + optional_size;
    let mut sections = Vec::new();
    if count > MAX_SECTIONS {
        report.partial(format!(
            "section count {count} exceeds the Windows limit of {MAX_SECTIONS}; sections not read"
        ));
    } else if table + count * 40 > head.len() {
        report.partial("the section table runs past the headers read; sections not read");
    } else {
        for index in 0..count {
            let at = table + index * 40;
            let raw_name = &head[at..at + 8];
            let length = raw_name.iter().position(|&byte| byte == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..length]).into_owned();
            let virtual_size = u32_at(&head, at + 8).unwrap_or(0);
            let rva = u32_at(&head, at + 12).unwrap_or(0);
            let raw_size = u32_at(&head, at + 16).unwrap_or(0);
            let raw_offset = u32_at(&head, at + 20).unwrap_or(0);
            let characteristics = u32_at(&head, at + 36).unwrap_or(0);
            if u64::from(rva) + u64::from(virtual_size.max(raw_size)) > 1 << 32 {
                report.partial(format!(
                    "section {name:?} wraps the 32-bit RVA space; ignored"
                ));
                continue;
            }
            let available = size.saturating_sub(u64::from(raw_offset));
            let file_backed = u64::from(raw_size).min(available) as u32;
            if file_backed < raw_size {
                report.partial(format!(
                    "section {name:?} raw data (0x{raw_size:x} bytes at 0x{raw_offset:x}) runs \
                     past the end of the file"
                ));
            }
            sections.push(SectionHeader {
                name,
                rva,
                virtual_size,
                raw_offset,
                raw_size,
                file_backed,
                characteristics: format!("0x{characteristics:08x}"),
                executable: characteristics & (0x20 | 0x2000_0000) != 0 && file_backed > 0,
            });
        }
    }
    report.sections = sections.clone();
    let layout = Layout {
        pe32_plus,
        machine,
        image_base,
        entry_rva: dword(16),
        dll: characteristics & 0x2000 != 0,
        subsystem,
        size_of_headers,
        file_size: size,
        sections,
        directories,
    };
    if full {
        report.checksum = Some(checksum(&mut source, optional as u64 + 64, dword(64))?);
    }
    report.rich = rich(&head, pe);
    report.tls = tls(&mut source, &layout, &mut report)?;
    report.load_config = load_config(&mut source, &layout, &mut report)?;
    report.debug = debug(&mut source, &layout, &mut report)?;
    report.certificates = certificates(&mut source, &layout, &mut report)?;
    report.overlay = overlay(&mut source, &layout, report.certificates.as_ref(), full)?;
    report.clr = clr(&mut source, &layout, &mut report)?;
    report.layout = Some(layout);
    Ok(report)
}

/// The PE image checksum (as `CheckSumMappedFile` computes it): 16-bit
/// one's-complement-style sum of the file with the checksum field as zero,
/// plus the file length.
fn checksum<R: ReadAt>(
    source: &mut Source<'_, R>,
    field_offset: u64,
    stored: u32,
) -> io::Result<Checksum> {
    let stored_text = format!("0x{stored:08x}");
    if source.size > MAX_STREAMED_BYTES {
        return Ok(Checksum {
            stored: stored_text,
            computed: None,
            matches: None,
            note: Some(format!(
                "not computed: the file exceeds {MAX_STREAMED_BYTES} bytes"
            )),
        });
    }
    let mut sum: u64 = 0;
    let mut offset = 0_u64;
    const CHUNK: u64 = 1 << 20;
    while offset < source.size {
        let length = (source.size - offset).min(CHUNK) as usize;
        let mut chunk = source.bytes(offset, length)?.unwrap_or_default();
        // Zero the checksum field where it falls in this chunk.
        for index in 0..4 {
            let at = field_offset + index;
            if at >= offset && at < offset + length as u64 {
                chunk[(at - offset) as usize] = 0;
            }
        }
        let mut words = chunk.chunks_exact(2);
        for pair in &mut words {
            sum += u64::from(u16::from_le_bytes([pair[0], pair[1]]));
            sum = (sum & 0xffff) + (sum >> 16);
        }
        if let [last] = words.remainder() {
            sum += u64::from(*last);
            sum = (sum & 0xffff) + (sum >> 16);
        }
        offset += length as u64;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    let computed = (sum as u32).wrapping_add(source.size as u32);
    Ok(Checksum {
        stored: stored_text,
        computed: Some(format!("0x{computed:08x}")),
        matches: Some(computed == stored),
        note: (stored == 0).then(|| "the stored checksum is zero (not set by the linker)".into()),
    })
}

/// The undocumented `Rich` header the Microsoft linker writes after the DOS
/// stub: product IDs and object counts, XOR-masked with a checksum key.
fn rich(head: &[u8], pe: usize) -> Option<Rich> {
    let end = pe.min(head.len());
    let mut rich_at = None;
    let mut at = 0x80;
    while at + 8 <= end {
        if &head[at..at + 4] == b"Rich" {
            rich_at = Some(at);
            break;
        }
        at += 4;
    }
    let rich_at = rich_at?;
    let key = u32_at(head, rich_at + 4)?;
    let mut start = None;
    let mut cursor = rich_at;
    while cursor >= 0x44 {
        cursor -= 4;
        if u32_at(head, cursor)? ^ key == 0x536e_6144 {
            start = Some(cursor);
            break;
        }
    }
    let start = start?;
    let mut entries = Vec::new();
    let mut status = "complete";
    let mut position = start + 16;
    while position + 8 <= rich_at {
        if entries.len() == MAX_RICH_ENTRIES {
            status = "partial";
            break;
        }
        let comp = u32_at(head, position)? ^ key;
        let count = u32_at(head, position + 4)? ^ key;
        entries.push(RichEntry {
            product_id: (comp >> 16) as u16,
            build: comp as u16,
            count,
        });
        position += 8;
    }
    // The key is a checksum of the DOS header (e_lfanew zeroed) and the
    // entries.
    let mut checksum = start as u32;
    for (index, &byte) in head[..start].iter().enumerate() {
        if (0x3c..0x40).contains(&index) {
            continue;
        }
        checksum = checksum.wrapping_add(u32::from(byte).rotate_left(index as u32));
    }
    let mut position = start + 16;
    while position + 8 <= rich_at {
        let comp = u32_at(head, position)? ^ key;
        let count = u32_at(head, position + 4)? ^ key;
        checksum = checksum.wrapping_add(comp.rotate_left(count % 32));
        position += 8;
    }
    Some(Rich {
        status,
        file_offset: start as u64,
        key: format!("0x{key:08x}"),
        checksum_valid: checksum == key,
        entries,
    })
}

/// Read `len` bytes of a directory at an RVA, or say why not.
fn directory_bytes<R: ReadAt>(
    source: &mut Source<'_, R>,
    layout: &Layout,
    rva: u32,
    len: usize,
) -> io::Result<Result<Vec<u8>, String>> {
    let Some((offset, available)) = layout.map(rva) else {
        return Ok(Err(format!(
            "RVA 0x{rva:x} lies in no section's file-backed bytes"
        )));
    };
    let length = (len as u64).min(available) as usize;
    Ok(source
        .bytes(offset, length)?
        .ok_or_else(|| format!("RVA 0x{rva:x} runs past the end of the file")))
}

fn read_pointer(bytes: &[u8], at: usize, wide: bool) -> Option<u64> {
    if wide {
        u64_at(bytes, at)
    } else {
        u32_at(bytes, at).map(u64::from)
    }
}

fn tls<R: ReadAt>(
    source: &mut Source<'_, R>,
    layout: &Layout,
    report: &mut PeHeaderReport,
) -> io::Result<Option<Tls>> {
    let Some((rva, _)) = layout.directory(9) else {
        return Ok(None);
    };
    let wide = layout.pe32_plus;
    let need = if wide { 40 } else { 24 };
    let bytes = match directory_bytes(source, layout, rva, need)? {
        Ok(bytes) if bytes.len() == need => bytes,
        Ok(_) | Err(_) => {
            report.partial("the TLS directory is not file-backed in full");
            return Ok(Some(Tls {
                status: "failed",
                raw_data_start: String::new(),
                raw_data_end: String::new(),
                index_address: String::new(),
                callbacks_address: String::new(),
                callbacks: Vec::new(),
                callbacks_truncated: false,
                diagnostic: Some("the TLS directory is not file-backed in full".into()),
            }));
        }
    };
    let width = if wide { 8 } else { 4 };
    let pointer = |index: usize| read_pointer(&bytes, index * width, wide).unwrap_or(0);
    let callbacks_va = pointer(3);
    let mut tls = Tls {
        status: "complete",
        raw_data_start: hex(pointer(0)),
        raw_data_end: hex(pointer(1)),
        index_address: hex(pointer(2)),
        callbacks_address: hex(callbacks_va),
        callbacks: Vec::new(),
        callbacks_truncated: false,
        diagnostic: None,
    };
    if callbacks_va == 0 {
        return Ok(Some(tls));
    }
    let Some(callbacks_rva) = layout.rva_of(callbacks_va) else {
        tls.status = "partial";
        tls.diagnostic = Some("AddressOfCallBacks lies outside the image".into());
        report.partial("TLS AddressOfCallBacks lies outside the image");
        return Ok(Some(tls));
    };
    let array = match directory_bytes(
        source,
        layout,
        callbacks_rva,
        (MAX_TLS_CALLBACKS + 1) * width,
    )? {
        Ok(bytes) => bytes,
        Err(reason) => {
            tls.status = "partial";
            report.partial(format!("TLS callback array: {reason}"));
            tls.diagnostic = Some(reason);
            return Ok(Some(tls));
        }
    };
    let mut terminated = false;
    for index in 0..=MAX_TLS_CALLBACKS {
        let Some(callback) = read_pointer(&array, index * width, wide) else {
            break;
        };
        if callback == 0 {
            terminated = true;
            break;
        }
        if index == MAX_TLS_CALLBACKS {
            tls.callbacks_truncated = true;
            break;
        }
        tls.callbacks.push(TlsCallback {
            address: hex(callback),
            in_executable_section: layout
                .rva_of(callback)
                .is_some_and(|rva| layout.executable_rva(rva)),
        });
    }
    if !terminated {
        tls.status = "partial";
        let reason = if tls.callbacks_truncated {
            format!("more than {MAX_TLS_CALLBACKS} TLS callbacks; the list is truncated")
        } else {
            "the TLS callback array is not terminated within its file-backed bytes".into()
        };
        report.partial(reason.clone());
        tls.diagnostic = Some(reason);
    }
    Ok(Some(tls))
}

fn load_config<R: ReadAt>(
    source: &mut Source<'_, R>,
    layout: &Layout,
    report: &mut PeHeaderReport,
) -> io::Result<Option<LoadConfig>> {
    let Some((rva, directory_size)) = layout.directory(10) else {
        return Ok(None);
    };
    let mut config = LoadConfig {
        status: "complete",
        size: 0,
        bytes_read: 0,
        security_cookie: None,
        se_handler_table: None,
        se_handler_count: None,
        guard_cf_check_function_pointer: None,
        guard_cf_dispatch_function_pointer: None,
        guard_cf_function_table: None,
        guard_cf_function_count: None,
        guard_flags: None,
        chpe_metadata_pointer: None,
        diagnostic: None,
    };
    let bytes = match directory_bytes(source, layout, rva, 0x400)? {
        Ok(bytes) if bytes.len() >= 4 => bytes,
        Ok(_) | Err(_) => {
            config.status = "failed";
            config.diagnostic = Some("the load configuration is not file-backed".into());
            report.partial("the load configuration is not file-backed");
            return Ok(Some(config));
        }
    };
    let declared = u32_at(&bytes, 0).unwrap_or(0);
    config.size = declared;
    // Windows reads the structure's own Size field; older x86 images
    // declare the directory as 64 bytes while the structure is larger.
    let mut length = (declared as usize).min(bytes.len());
    if declared as usize > bytes.len() {
        config.status = "partial";
        config.diagnostic = Some(format!(
            "Size 0x{declared:x} exceeds the 0x{:x} file-backed bytes read",
            bytes.len()
        ));
        report.partial("the load configuration's Size runs past its file-backed bytes");
    }
    if length < 4 {
        length = 4;
    }
    config.bytes_read = length as u32;
    let _ = directory_size;
    let wide = layout.pe32_plus;
    let field = |offset: usize, width: usize| -> Option<u64> {
        if offset + width > length {
            return None;
        }
        match width {
            8 => u64_at(&bytes, offset),
            _ => u32_at(&bytes, offset).map(u64::from),
        }
    };
    let pointer_width = if wide { 8 } else { 4 };
    // (cookie, seh table, seh count, check, dispatch, table, count, flags, chpe)
    let offsets: [usize; 9] = if wide {
        [88, 96, 104, 112, 120, 128, 136, 144, 200]
    } else {
        [60, 64, 68, 72, 76, 80, 84, 88, 124]
    };
    let pointer = |index: usize| field(offsets[index], pointer_width);
    config.security_cookie = pointer(0).map(hex);
    if !wide {
        config.se_handler_table = pointer(1).map(hex);
        config.se_handler_count = pointer(2);
    }
    config.guard_cf_check_function_pointer = pointer(3).map(hex);
    config.guard_cf_dispatch_function_pointer = pointer(4).map(hex);
    config.guard_cf_function_table = pointer(5).map(hex);
    config.guard_cf_function_count = pointer(6);
    config.guard_flags = field(offsets[7], 4).map(|value| flags(value as u32, &GUARD_FLAGS));
    config.chpe_metadata_pointer = pointer(8).map(hex);
    Ok(Some(config))
}

fn debug<R: ReadAt>(
    source: &mut Source<'_, R>,
    layout: &Layout,
    report: &mut PeHeaderReport,
) -> io::Result<Option<Debug>> {
    let Some((rva, size)) = layout.directory(6) else {
        return Ok(None);
    };
    let mut debug = Debug {
        status: "complete",
        entries: Vec::new(),
        entries_truncated: false,
        codeview: None,
        pogo: false,
        repro: false,
        ex_dll_characteristics: None,
        diagnostics: Vec::new(),
    };
    let declared = (size / 28) as usize;
    if size % 28 != 0 {
        debug.status = "partial";
        debug
            .diagnostics
            .push(format!("directory size {size} is not a multiple of 28"));
    }
    let count = declared.min(MAX_DEBUG_ENTRIES);
    if declared > MAX_DEBUG_ENTRIES {
        debug.entries_truncated = true;
        debug.status = "partial";
        debug.diagnostics.push(format!(
            "{declared} entries; the first {MAX_DEBUG_ENTRIES} are read"
        ));
    }
    let bytes = match directory_bytes(source, layout, rva, count * 28)? {
        Ok(bytes) => bytes,
        Err(reason) => {
            debug.status = "failed";
            debug.diagnostics.push(reason);
            report.partial("the debug directory is not file-backed");
            return Ok(Some(debug));
        }
    };
    if bytes.len() < count * 28 {
        debug.status = "partial";
        debug
            .diagnostics
            .push("the debug directory runs past its file-backed bytes".into());
    }
    for index in 0..bytes.len() / 28 {
        let at = index * 28;
        let kind = u32_at(&bytes, at + 12).unwrap_or(0);
        let data_size = u32_at(&bytes, at + 16).unwrap_or(0);
        let data_rva = u32_at(&bytes, at + 20).unwrap_or(0);
        let pointer = u32_at(&bytes, at + 24).unwrap_or(0);
        let mut entry = DebugEntry {
            kind,
            type_name: debug_type_name(kind),
            size: data_size,
            rva: data_rva,
            file_offset: pointer,
            timestamp: u32_at(&bytes, at + 4).unwrap_or(0),
            signature: None,
        };
        let in_file = u64::from(pointer) + u64::from(data_size) <= source.size && pointer != 0;
        if data_size != 0 && !in_file {
            debug.status = "partial";
            debug.diagnostics.push(format!(
                "entry {index} ({}) data at file offset 0x{pointer:x} runs past the file",
                entry.type_name
            ));
        }
        match kind {
            2 if in_file && data_size >= 16 => {
                let length = (data_size as usize).min(24 + MAX_PATH_BYTES);
                if let Some(data) = source.bytes(u64::from(pointer), length)? {
                    debug.codeview = codeview(&data, data_size as usize);
                    entry.signature = data
                        .get(..4)
                        .map(|magic| String::from_utf8_lossy(magic).into_owned());
                }
            }
            13 => {
                debug.pogo = true;
                if in_file
                    && data_size >= 4
                    && let Some(data) = source.bytes(u64::from(pointer), 4)?
                {
                    entry.signature = Some(
                        String::from_utf8_lossy(&data)
                            .trim_end_matches('\0')
                            .to_owned(),
                    );
                }
            }
            16 => debug.repro = true,
            20 if in_file && data_size >= 4 => {
                if let Some(data) = source.bytes(u64::from(pointer), 4)? {
                    debug.ex_dll_characteristics =
                        u32_at(&data, 0).map(|value| flags(value, &EX_DLL_CHARACTERISTICS));
                }
            }
            _ => {}
        }
        debug.entries.push(entry);
    }
    if debug.status != "complete" {
        report.partial("the debug directory was not read in full");
    }
    Ok(Some(debug))
}

fn guid(bytes: &[u8]) -> Option<String> {
    let data1 = u32_at(bytes, 0)?;
    let data2 = u16_at(bytes, 4)?;
    let data3 = u16_at(bytes, 6)?;
    let rest = bytes.get(8..16)?;
    Some(format!(
        "{data1:08X}-{data2:04X}-{data3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7]
    ))
}

fn codeview(data: &[u8], declared: usize) -> Option<CodeView> {
    let (format, path_at, age, guid_text, signature) = match data.get(..4)? {
        b"RSDS" => (
            "RSDS",
            24,
            u32_at(data, 20)?,
            Some(guid(data.get(4..20)?)?),
            None,
        ),
        b"NB10" => (
            "NB10",
            16,
            u32_at(data, 12)?,
            None,
            Some(format!("0x{:08x}", u32_at(data, 8)?)),
        ),
        _ => return None,
    };
    let raw = data.get(path_at..)?;
    let terminator = raw.iter().position(|&byte| byte == 0);
    let path = &raw[..terminator.unwrap_or(raw.len())];
    Some(CodeView {
        format,
        pdb_path: String::from_utf8_lossy(path).into_owned(),
        guid: guid_text,
        signature,
        age,
        path_truncated: terminator.is_none() && declared > data.len(),
    })
}

fn certificate_type(kind: u16) -> &'static str {
    match kind {
        1 => "x509",
        2 => "pkcs_signed_data",
        3 => "reserved_1",
        4 => "ts_stack_signed",
        _ => "other",
    }
}

fn certificates<R: ReadAt>(
    source: &mut Source<'_, R>,
    layout: &Layout,
    report: &mut PeHeaderReport,
) -> io::Result<Option<Certificates>> {
    let Some((offset, size)) = layout.directory(4) else {
        return Ok(None);
    };
    let end = u64::from(offset) + u64::from(size);
    let mut table = Certificates {
        status: "complete",
        file_offset: offset,
        size,
        within_file: end <= source.size,
        at_end_of_file: end == source.size,
        entries: Vec::new(),
        note: "bounds and entry headers only; the signature is neither decoded nor validated",
        diagnostic: None,
    };
    if !table.within_file {
        table.status = "failed";
        table.diagnostic = Some(format!(
            "the table (0x{size:x} bytes at file offset 0x{offset:x}) runs past the file"
        ));
        report.partial("the certificate table runs past the end of the file");
        return Ok(Some(table));
    }
    let mut cursor = u64::from(offset);
    while cursor + 8 <= end {
        if table.entries.len() == MAX_CERTIFICATES {
            table.status = "partial";
            table.diagnostic = Some(format!("more than {MAX_CERTIFICATES} entries"));
            break;
        }
        let Some(header) = source.bytes(cursor, 8)? else {
            break;
        };
        let length = u32_at(&header, 0).unwrap_or(0);
        if length < 8 || cursor + u64::from(length) > end {
            table.status = "partial";
            table.diagnostic = Some(format!(
                "entry at file offset 0x{cursor:x} declares length {length}, outside the table"
            ));
            break;
        }
        let kind = u16_at(&header, 6).unwrap_or(0);
        table.entries.push(CertificateEntry {
            file_offset: cursor,
            length,
            revision: format!("0x{:04x}", u16_at(&header, 4).unwrap_or(0)),
            kind,
            type_name: certificate_type(kind),
        });
        cursor += (u64::from(length) + 7) & !7;
    }
    if table.status != "complete" {
        report.partial("the certificate table entries were not walked in full");
    }
    Ok(Some(table))
}

fn overlay<R: ReadAt>(
    source: &mut Source<'_, R>,
    layout: &Layout,
    certificates: Option<&Certificates>,
    digest: bool,
) -> io::Result<Option<Overlay>> {
    let mut end = u64::from(layout.size_of_headers).min(source.size);
    for section in &layout.sections {
        if section.raw_size != 0 {
            end = end.max(u64::from(section.raw_offset) + u64::from(section.file_backed));
        }
    }
    if end >= source.size {
        return Ok(None);
    }
    let size = source.size - end;
    let (contains, certificate_bytes) = match certificates {
        Some(table) if table.within_file && u64::from(table.file_offset) >= end => {
            (true, u64::from(table.size))
        }
        _ => (false, 0),
    };
    let mut overlay = Overlay {
        file_offset: end,
        size,
        sha256: None,
        contains_certificate_table: contains,
        size_excluding_certificate_table: size.saturating_sub(certificate_bytes),
        note: None,
    };
    if !digest {
        return Ok(Some(overlay));
    }
    if size > MAX_STREAMED_BYTES {
        overlay.note = Some(format!(
            "digest not computed: the overlay exceeds {MAX_STREAMED_BYTES} bytes"
        ));
        return Ok(Some(overlay));
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut cursor = end;
    while cursor < source.size {
        let length = (source.size - cursor).min(1 << 20) as usize;
        let chunk = source.bytes(cursor, length)?.unwrap_or_default();
        hasher.update(&chunk);
        cursor += length as u64;
    }
    overlay.sha256 = Some(format!("{:x}", hasher.finalize()));
    Ok(Some(overlay))
}

fn clr<R: ReadAt>(
    source: &mut Source<'_, R>,
    layout: &Layout,
    report: &mut PeHeaderReport,
) -> io::Result<Option<Clr>> {
    let Some((rva, _)) = layout.directory(14) else {
        return Ok(None);
    };
    let bytes = match directory_bytes(source, layout, rva, 72)? {
        Ok(bytes) if bytes.len() >= 24 => bytes,
        _ => {
            report.partial("the CLI header is not file-backed");
            return Ok(Some(Clr {
                status: "failed",
                header_size: 0,
                runtime_version: String::new(),
                flags: flags(0, &CLR_FLAGS),
                entry_point_token: String::new(),
                metadata_rva: 0,
                metadata_size: 0,
                metadata_version: None,
                diagnostic: Some("the CLI header is not file-backed".into()),
            }));
        }
    };
    let metadata_rva = u32_at(&bytes, 8).unwrap_or(0);
    let metadata_size = u32_at(&bytes, 12).unwrap_or(0);
    let mut clr = Clr {
        status: "complete",
        header_size: u32_at(&bytes, 0).unwrap_or(0),
        runtime_version: format!(
            "{}.{}",
            u16_at(&bytes, 4).unwrap_or(0),
            u16_at(&bytes, 6).unwrap_or(0)
        ),
        flags: flags(u32_at(&bytes, 16).unwrap_or(0), &CLR_FLAGS),
        entry_point_token: format!("0x{:08x}", u32_at(&bytes, 20).unwrap_or(0)),
        metadata_rva,
        metadata_size,
        metadata_version: None,
        diagnostic: None,
    };
    match directory_bytes(source, layout, metadata_rva, 16 + 256)? {
        Ok(root) if root.len() >= 16 && u32_at(&root, 0) == Some(0x424a_5342) => {
            let length = u32_at(&root, 12).unwrap_or(0) as usize;
            let text = root.get(16..16 + length.min(255)).unwrap_or_default();
            let text = &text[..text
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(text.len())];
            clr.metadata_version = Some(String::from_utf8_lossy(text).into_owned());
        }
        _ => {
            clr.status = "partial";
            clr.diagnostic = Some("no BSJB metadata root at the metadata RVA".into());
            report.partial("the CLI metadata root was not found");
        }
    }
    Ok(Some(clr))
}

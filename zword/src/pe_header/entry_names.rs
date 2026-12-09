//! Names for a PE image's entry points by role, each with the basis it rests
//! on:
//!
//! - `symbol`: a COFF symbol table entry (MinGW and other GNU links keep one)
//!   names the address. Observed.
//! - `export`: the export directory names the address. Observed.
//! - `crt_pattern`: the bytes match a recognised Microsoft C runtime startup
//!   shape (security-cookie initialisation, then the call or jump the CRT
//!   makes); the role names follow from it. Inferred.
//! - `subsystem_derived`: only the image's subsystem and characteristics say
//!   what the loader calls the entry as (WinMain-style CRT startup, DLL entry,
//!   driver entry, EFI image entry). Inferred, weaker.
//! - `tls_directory`: a pointer in the TLS callback array. The pointer is
//!   observed; that a function starts there is inferred.
//!
//! The CRT recognisers decode x86-64 code only, bounded to a few hundred
//! instructions. Other architectures get subsystem-derived names.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use serde::Serialize;
use serde_json::{Value, json};

use super::PeHeaderReport;

/// Instructions decoded in one function by a recogniser.
const MAX_FUNCTION_INSTRUCTIONS: usize = 600;
const MAX_FUNCTION_BYTES: usize = 0x1000;
const MAX_STUB_INSTRUCTIONS: usize = 24;
const MAX_IMPORT_PAGES: usize = 16;
const MAX_EXPORT_PAGES: usize = 16;
const MAX_SYMBOLS: u32 = 1 << 20;
const MAX_STRING_TABLE: u32 = 16 << 20;

/// The x64 default security cookie (`DEFAULT_SECURITY_COOKIE`) that
/// `__security_init_cookie` compares against.
const DEFAULT_COOKIE_64: u64 = 0x0000_2B99_2DDF_A232;
const DEFAULT_COOKIE_32: u64 = 0xBB40_E64E;

#[derive(Debug, Clone, Serialize)]
pub struct EntryName {
    pub name: String,
    pub address: String,
    pub rva: u32,
    /// `image_entry`, `user_entry` (the function the CRT startup calls),
    /// `crt_internal`, `tls_callback` or `exported_entry`.
    pub role: &'static str,
    /// `symbol`, `export`, `crt_pattern`, `subsystem_derived` or `tls_directory`.
    pub basis: &'static str,
    /// `observed` for a name a table of the file gives, `inferred` otherwise.
    pub confidence: &'static str,
    /// Other names a query may use for the same role (searched by find_function).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<&'static str>,
    pub evidence: String,
}

impl EntryName {
    pub fn va(&self) -> u64 {
        u64::from_str_radix(self.address.trim_start_matches("0x"), 16).unwrap_or(0)
    }

    pub fn compact(&self) -> Value {
        json!({
            "name": self.name,
            "address": self.address,
            "role": self.role,
            "basis": self.basis,
        })
    }

    /// Whether a query names this entry, by its name or an alias.
    pub fn answers(&self, query: &str, ignore_case: bool) -> bool {
        let same = |name: &str| {
            if ignore_case {
                name.eq_ignore_ascii_case(query)
            } else {
                name == query
            }
        };
        same(&self.name) || self.aliases.iter().any(|alias| same(alias))
    }
}

/// The ordinary imports of an image, by IAT slot.
#[derive(Debug, Default)]
pub struct Imports {
    /// Preferred-address IAT slot to imported name (`#ordinal` without a name).
    pub slots: BTreeMap<u64, String>,
    pub names: BTreeSet<String>,
    pub libraries: Vec<String>,
    pub note: Option<String>,
}

impl Imports {
    pub(super) fn read_with_base(&mut self, path: &Path, base: u64) {
        let mut offset = 0;
        for _ in 0..MAX_IMPORT_PAGES {
            let page = match crate::pe_metadata::read_imports(path, offset, 256) {
                Ok(page) => page,
                Err(error) => {
                    self.note = Some(format!("{error:#}"));
                    return;
                }
            };
            for row in &page.records {
                let name = row
                    .name
                    .as_ref()
                    .map(|name| name.text.clone())
                    .or_else(|| row.ordinal.map(|ordinal| format!("#{ordinal}")))
                    .unwrap_or_default();
                if !self
                    .libraries
                    .iter()
                    .any(|library| library.eq_ignore_ascii_case(&row.library.text))
                {
                    self.libraries.push(row.library.text.clone());
                }
                self.slots
                    .insert(base.wrapping_add(u64::from(row.iat_rva)), name.clone());
                self.names.insert(name);
            }
            if !matches!(page.status, "complete" | "partial") {
                self.note = page.diagnostic.clone();
                return;
            }
            match page.next_offset {
                Some(next) => offset = next,
                None => return,
            }
        }
        self.note = Some(format!(
            "more than {} imports; the rest were not read",
            MAX_IMPORT_PAGES * 256
        ));
    }

    fn has(&self, names: &[&str]) -> bool {
        names.iter().any(|name| self.names.contains(*name))
    }
}

/// Named exports as (name, RVA), without forwarders.
pub fn read_exports(path: &Path) -> Vec<(String, u32)> {
    let mut exports = Vec::new();
    let mut offset = 0;
    for _ in 0..MAX_EXPORT_PAGES {
        let Ok(page) = crate::pe_metadata::read_exports(path, offset, 256) else {
            break;
        };
        for row in page.records {
            if row.forwarder.is_none()
                && let Some(name) = row.name
            {
                exports.push((name.text, row.target_rva));
            }
        }
        match page.next_offset {
            Some(next) => offset = next,
            None => break,
        }
    }
    exports
}

/// The vocabulary of entry names, the role each plays, and the aliases a
/// query may use for it.
fn role_of(name: &str) -> Option<(&'static str, &'static [&'static str])> {
    Some(match name {
        "WinMainCRTStartup" | "wWinMainCRTStartup" | "mainCRTStartup" | "wmainCRTStartup" => {
            ("image_entry", &[])
        }
        "_DllMainCRTStartup" | "DllMainCRTStartup" => ("image_entry", &["DllMainCRTStartup"]),
        "GsDriverEntry" => ("image_entry", &[]),
        "_ModuleEntryPoint" | "efi_main" => ("image_entry", &["efi_main", "_ModuleEntryPoint"]),
        "WinMain" | "wWinMain" | "main" | "wmain" | "DllMain" | "DriverEntry" => {
            ("user_entry", &[])
        }
        "ScreenSaverProc" | "ScreenSaverConfigureDialog" | "RegisterDialogClasses" => {
            ("exported_entry", &[])
        }
        _ => return None,
    })
}

/// A COFF or decorated symbol name reduced to the vocabulary spelling
/// (`_WinMain@16` is `WinMain`).
fn undecorate(name: &str) -> &str {
    let name = name.split('@').next().unwrap_or(name);
    if role_of(name).is_some() {
        return name;
    }
    name.strip_prefix('_').unwrap_or(name)
}

pub struct Naming {
    pub names: Vec<EntryName>,
    pub note: Option<String>,
}

struct Builder {
    image_base: u64,
    names: Vec<EntryName>,
    seen: BTreeSet<(u64, String)>,
}

impl Builder {
    fn push(
        &mut self,
        va: u64,
        name: &str,
        role: &'static str,
        basis: &'static str,
        aliases: &[&'static str],
        evidence: String,
    ) {
        if !self.seen.insert((va, name.to_owned())) {
            return;
        }
        let rva = va.wrapping_sub(self.image_base) as u32;
        self.names.push(EntryName {
            name: name.to_owned(),
            address: format!("0x{va:x}"),
            rva,
            role,
            basis,
            confidence: if matches!(basis, "symbol" | "export") {
                "observed"
            } else {
                "inferred"
            },
            aliases: aliases.to_vec(),
            evidence,
        });
    }

    fn named(&self, va: u64) -> bool {
        self.names
            .iter()
            .any(|name| name.va() == va && matches!(name.basis, "symbol" | "export"))
    }
}

/// Name the entry points of a parsed image. `code` reads file-backed bytes of
/// executable sections at a preferred VA.
pub fn name_entries(
    report: &PeHeaderReport,
    imports: &Imports,
    exports: &[(String, u32)],
    code: &mut dyn FnMut(u64, usize) -> Option<Vec<u8>>,
) -> Naming {
    let Some(layout) = report.layout.as_ref() else {
        return Naming {
            names: Vec::new(),
            note: None,
        };
    };
    let mut builder = Builder {
        image_base: layout.image_base,
        names: Vec::new(),
        seen: BTreeSet::new(),
    };
    let mut notes = Vec::new();
    // Observed names first: COFF symbols and exports in the vocabulary.
    for (name, va) in &report.coff_symbols {
        let plain = undecorate(name);
        if let Some((role, aliases)) = role_of(plain) {
            builder.push(
                *va,
                plain,
                role,
                "symbol",
                aliases,
                format!("COFF symbol {name}"),
            );
        }
    }
    for (name, rva) in exports {
        let plain = undecorate(name);
        if let Some((role, aliases)) = role_of(plain) {
            builder.push(
                layout.image_base.wrapping_add(u64::from(*rva)),
                plain,
                role,
                "export",
                aliases,
                format!("export {name}"),
            );
        }
    }
    let role = report.role.as_ref().map(|role| role.value).unwrap_or("");
    let entry_rva = layout.entry_rva;
    let entry = layout.image_base.wrapping_add(u64::from(entry_rva));
    let x64 = layout.machine == 0x8664 && layout.pe32_plus;
    let cookie = report
        .load_config
        .as_ref()
        .and_then(|config| config.security_cookie.as_deref())
        .and_then(|text| u64::from_str_radix(text.trim_start_matches("0x"), 16).ok());
    let mut decoder = Code {
        code,
        imports,
        bitness: if layout.pe32_plus { 64 } else { 32 },
        image_base: layout.image_base,
        cookie,
        thunks: BTreeMap::new(),
    };
    if entry_rva != 0 && !matches!(role, "resource_only" | "no_code" | "dotnet_assembly") {
        let subsystem = layout.subsystem;
        if builder.named(entry) {
            // A table already names the entry.
        } else if matches!(subsystem, 10..=13) {
            builder.push(
                entry,
                "_ModuleEntryPoint",
                "image_entry",
                "subsystem_derived",
                &["efi_main"],
                format!(
                    "EFI subsystem {subsystem}: the firmware calls the image entry as \
                     EFI_STATUS (EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)"
                ),
            );
        } else if subsystem == 1 && role == "kernel_driver" {
            match x64.then(|| decoder.gs_driver_entry(entry)).flatten() {
                Some(driver_entry) => {
                    builder.push(
                        entry,
                        "GsDriverEntry",
                        "image_entry",
                        "crt_pattern",
                        &[],
                        "calls __security_init_cookie, then passes its DriverObject and \
                         RegistryPath arguments on"
                            .into(),
                    );
                    builder.push(
                        driver_entry,
                        "DriverEntry",
                        "user_entry",
                        "crt_pattern",
                        &[],
                        format!("called by GsDriverEntry at 0x{entry:x} after the cookie setup"),
                    );
                }
                None => builder.push(
                    entry,
                    "DriverEntry",
                    "image_entry",
                    "subsystem_derived",
                    &["GsDriverEntry"],
                    "native-subsystem driver: the I/O manager calls the image entry as \
                     NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING); whether a GS \
                     wrapper precedes the driver's own DriverEntry was not established"
                        .into(),
                ),
            }
        } else if layout.dll && matches!(subsystem, 2 | 3 | 9) {
            match x64.then(|| decoder.dll_main_crt_startup(entry)).flatten() {
                Some((dispatch, dll_main)) => {
                    builder.push(
                        entry,
                        "_DllMainCRTStartup",
                        "image_entry",
                        "crt_pattern",
                        &["DllMainCRTStartup"],
                        "checks reason DLL_PROCESS_ATTACH, calls __security_init_cookie, then \
                         jumps to dllmain_dispatch"
                            .into(),
                    );
                    builder.push(
                        dispatch,
                        "dllmain_dispatch",
                        "crt_internal",
                        "crt_pattern",
                        &[],
                        format!("the jump target of _DllMainCRTStartup at 0x{entry:x}"),
                    );
                    if let Some(dll_main) = dll_main {
                        builder.push(
                            dll_main,
                            "DllMain",
                            "user_entry",
                            "crt_pattern",
                            &[],
                            "called by dllmain_dispatch with the entry's arguments, and again \
                             with DLL_PROCESS_DETACH before dllmain_crt_dispatch when attach \
                             fails"
                                .into(),
                        );
                    } else {
                        notes.push(
                            "dllmain_dispatch did not match the recognised shape; DllMain is not \
                             named",
                        );
                    }
                }
                None => builder.push(
                    entry,
                    "_DllMainCRTStartup",
                    "image_entry",
                    "subsystem_derived",
                    &["DllMain", "DllMainCRTStartup"],
                    "IMAGE_FILE_DLL: the loader calls the image entry as BOOL WINAPI \
                     DllMain(HINSTANCE, DWORD reason, LPVOID); whether it is the CRT startup or \
                     the DLL's own DllMain was not established"
                        .into(),
                ),
            }
        } else if !layout.dll && matches!(subsystem, 2 | 3 | 9) {
            let gui = subsystem != 3;
            let found = x64.then(|| decoder.exe_crt_startup(entry, gui)).flatten();
            match found {
                Some(Startup {
                    user: Some((user, name, rule)),
                    ..
                }) => {
                    let startup = match name {
                        "wWinMain" => "wWinMainCRTStartup",
                        "WinMain" => "WinMainCRTStartup",
                        "wmain" => "wmainCRTStartup",
                        _ => "mainCRTStartup",
                    };
                    builder.push(
                        entry,
                        startup,
                        "image_entry",
                        "crt_pattern",
                        &[],
                        "calls __security_init_cookie, then jumps to __scrt_common_main".into(),
                    );
                    builder.push(user, name, "user_entry", "crt_pattern", &[], rule);
                }
                Some(Startup { user: None, .. }) => {
                    builder.push(
                        entry,
                        if gui {
                            "WinMainCRTStartup"
                        } else {
                            "mainCRTStartup"
                        },
                        "image_entry",
                        "crt_pattern",
                        if gui {
                            &["wWinMainCRTStartup"]
                        } else {
                            &["wmainCRTStartup"]
                        },
                        "calls __security_init_cookie, then jumps to __scrt_common_main; the \
                         call to the program's main function was not recognised"
                            .into(),
                    );
                    notes.push(
                        "the CRT startup was recognised but its call of WinMain or main was not",
                    );
                }
                None => builder.push(
                    entry,
                    if gui {
                        "WinMainCRTStartup"
                    } else {
                        "mainCRTStartup"
                    },
                    "image_entry",
                    "subsystem_derived",
                    if gui {
                        &["wWinMainCRTStartup"]
                    } else {
                        &["wmainCRTStartup"]
                    },
                    format!(
                        "the linker's default entry name for subsystem {subsystem} ({}); the \
                         CRT startup shape was not recognised, so narrow or wide and the main \
                         function are not established",
                        super::subsystem_name(subsystem)
                    ),
                ),
            }
        } else {
            notes.push("this subsystem has no conventional entry name; the entry is not named");
        }
        if !x64 && !builder.named(entry) {
            notes.push(
                "CRT startup patterns are recognised on x86-64 only; names on this machine are \
                 subsystem-derived",
            );
        }
    }
    // TLS callbacks.
    if let Some(tls) = &report.tls {
        for (index, callback) in tls.callbacks.iter().enumerate() {
            let Ok(va) = u64::from_str_radix(callback.address.trim_start_matches("0x"), 16) else {
                continue;
            };
            if builder.named(va) {
                continue;
            }
            builder.push(
                va,
                &format!("tls_callback_{index}"),
                "tls_callback",
                "tls_directory",
                &[],
                format!(
                    "entry {index} of the TLS callback array at {}{}",
                    tls.callbacks_address,
                    if callback.in_executable_section {
                        ""
                    } else {
                        "; it is not in an executable section"
                    }
                ),
            );
        }
    }
    notes.dedup();

    Naming {
        names: builder.names,
        note: (!notes.is_empty()).then(|| notes.join(". ")),
    }
}

/// Read the COFF symbol table for names in the entry vocabulary.
pub(super) fn coff_symbols(
    file: &mut File,
    report: &PeHeaderReport,
) -> std::io::Result<Vec<(String, u64)>> {
    let (Some(coff), Some(layout)) = (report.coff.as_ref(), report.layout.as_ref()) else {
        return Ok(Vec::new());
    };
    let pointer = u64::from(coff.pointer_to_symbol_table);
    let count = coff.number_of_symbols;
    if pointer == 0 || count == 0 || count > MAX_SYMBOLS {
        return Ok(Vec::new());
    }
    let table_bytes = u64::from(count) * 18;
    let Some(strings_at) = pointer.checked_add(table_bytes) else {
        return Ok(Vec::new());
    };
    if strings_at > layout.file_size {
        return Ok(Vec::new());
    }
    let mut table = vec![0; table_bytes as usize];
    file.seek(SeekFrom::Start(pointer))?;
    file.read_exact(&mut table)?;
    let mut strings = Vec::new();
    if strings_at + 4 <= layout.file_size {
        let mut size = [0; 4];
        file.seek(SeekFrom::Start(strings_at))?;
        file.read_exact(&mut size)?;
        let size = u32::from_le_bytes(size).min(MAX_STRING_TABLE);
        let size = u64::from(size).min(layout.file_size - strings_at) as usize;
        strings = vec![0; size];
        file.seek(SeekFrom::Start(strings_at))?;
        file.read_exact(&mut strings)?;
    }
    let mut found = Vec::new();
    let mut index = 0;
    while index < count as usize {
        let at = index * 18;
        let entry = &table[at..at + 18];
        let auxiliary = usize::from(entry[17]);
        let section = i16::from_le_bytes([entry[12], entry[13]]);
        let class = entry[16];
        let value = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
        let name = if entry[..4] == [0; 4] {
            let offset = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]) as usize;
            strings.get(offset..).map(|rest| {
                let end = rest
                    .iter()
                    .position(|&byte| byte == 0)
                    .unwrap_or(rest.len());
                String::from_utf8_lossy(&rest[..end.min(256)]).into_owned()
            })
        } else {
            let end = entry[..8].iter().position(|&byte| byte == 0).unwrap_or(8);
            Some(String::from_utf8_lossy(&entry[..end]).into_owned())
        };
        if let Some(name) = name
            && section > 0
            && matches!(class, 2 | 3)
            && role_of(undecorate(&name)).is_some()
            && let Some(header) = report.sections.get(section as usize - 1)
        {
            found.push((
                name,
                layout
                    .image_base
                    .wrapping_add(u64::from(header.rva))
                    .wrapping_add(u64::from(value)),
            ));
            if found.len() >= 64 {
                break;
            }
        }
        index += 1 + auxiliary;
    }
    Ok(found)
}

struct Startup {
    /// The program's main function, its name and the rule that found it.
    user: Option<(u64, &'static str, String)>,
}

struct Code<'a> {
    code: &'a mut dyn FnMut(u64, usize) -> Option<Vec<u8>>,
    imports: &'a Imports,
    bitness: u32,
    image_base: u64,
    cookie: Option<u64>,
    thunks: BTreeMap<u64, Option<String>>,
}

#[derive(Clone)]
struct Event {
    instruction: Instruction,
    /// For a call: the direct target, when not an import.
    direct: Option<u64>,
    /// For a call: the import it reaches (directly or through a thunk).
    import: Option<String>,
    /// For a direct call: whether EDX was last set to zero.
    edx_zero: bool,
}

impl Code<'_> {
    fn decode(&mut self, va: u64, max_bytes: usize, max_instructions: usize) -> Vec<Instruction> {
        let Some(bytes) = (self.code)(va, max_bytes) else {
            return Vec::new();
        };
        let mut decoder = Decoder::with_ip(self.bitness, &bytes, va, DecoderOptions::NONE);
        let mut out = Vec::new();
        let mut int3 = 0;
        while decoder.can_decode() && out.len() < max_instructions {
            let instruction = decoder.decode();
            if instruction.is_invalid() {
                break;
            }
            if instruction.mnemonic() == Mnemonic::Int3 {
                int3 += 1;
                if int3 >= 2 {
                    break;
                }
            } else {
                int3 = 0;
            }
            out.push(instruction);
        }
        out
    }

    /// The memory address an instruction's first operand reads, for a
    /// RIP-relative or absolute operand.
    fn memory_target(instruction: &Instruction) -> Option<u64> {
        if instruction.op_count() == 0 || instruction.op0_kind() != OpKind::Memory {
            return None;
        }
        if instruction.is_ip_rel_memory_operand() {
            return Some(instruction.ip_rel_memory_address());
        }
        (instruction.memory_base() == Register::None
            && instruction.memory_index() == Register::None)
            .then(|| instruction.memory_displacement64())
    }

    /// The import a thunk at `va` jumps through (`jmp [slot]`), if any.
    fn thunk_import(&mut self, va: u64) -> Option<String> {
        if let Some(known) = self.thunks.get(&va) {
            return known.clone();
        }
        let found = self
            .decode(va, 16, 1)
            .first()
            .filter(|instruction| instruction.mnemonic() == Mnemonic::Jmp)
            .and_then(Self::memory_target)
            .and_then(|slot| self.imports.slots.get(&slot).cloned());
        self.thunks.insert(va, found.clone());
        found
    }

    fn near_target(instruction: &Instruction) -> Option<u64> {
        matches!(
            instruction.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
        .then(|| instruction.near_branch_target())
    }

    fn events(&mut self, va: u64, max_instructions: usize) -> Vec<Event> {
        let instructions = self.decode(va, MAX_FUNCTION_BYTES, max_instructions);
        let mut events = Vec::with_capacity(instructions.len());
        let mut edx_zero = false;
        for instruction in instructions {
            let mut event = Event {
                instruction,
                direct: None,
                import: None,
                edx_zero: false,
            };
            if instruction.mnemonic() == Mnemonic::Call {
                if let Some(slot) = Self::memory_target(&instruction) {
                    event.import = self.imports.slots.get(&slot).cloned();
                } else if let Some(target) = Self::near_target(&instruction) {
                    match self.thunk_import(target) {
                        Some(import) => event.import = Some(import),
                        None => {
                            event.direct = Some(target);
                            event.edx_zero = edx_zero;
                        }
                    }
                }
                edx_zero = false;
            } else if instruction.op_count() > 0
                && instruction.op0_kind() == OpKind::Register
                && matches!(
                    instruction.op0_register(),
                    Register::EDX | Register::RDX | Register::DX | Register::DL
                )
            {
                edx_zero = (instruction.mnemonic() == Mnemonic::Xor
                    && instruction.op1_kind() == OpKind::Register
                    && instruction.op1_register() == instruction.op0_register())
                    || (instruction.mnemonic() == Mnemonic::Mov
                        && matches!(
                            instruction.op1_kind(),
                            OpKind::Immediate32 | OpKind::Immediate32to64
                        )
                        && instruction.immediate(1) == 0);
            }
            events.push(event);
        }
        events
    }

    /// Whether the function at `va` is `__security_init_cookie`: it reads
    /// the load configuration's cookie, or compares with the default cookie.
    fn is_cookie_init(&mut self, va: u64) -> bool {
        let instructions = self.decode(va, 0x200, 64);
        instructions.iter().any(|instruction| {
            (0..instruction.op_count()).any(|operand| match instruction.op_kind(operand) {
                OpKind::Immediate64 | OpKind::Immediate32to64 | OpKind::Immediate32 => {
                    let value = instruction.immediate(operand);
                    value == DEFAULT_COOKIE_64 || value == DEFAULT_COOKIE_32
                }
                OpKind::Memory => {
                    let address = if instruction.is_ip_rel_memory_operand() {
                        Some(instruction.ip_rel_memory_address())
                    } else {
                        (instruction.memory_base() == Register::None)
                            .then(|| instruction.memory_displacement64())
                    };
                    address.is_some() && address == self.cookie
                }
                _ => false,
            })
        })
    }

    /// `GsDriverEntry`: save the two arguments, call the cookie setup, call
    /// the driver's DriverEntry with them (or jump to it).
    fn gs_driver_entry(&mut self, entry: u64) -> Option<u64> {
        let instructions = self.decode(entry, 0x100, MAX_STUB_INSTRUCTIONS);
        let mut cookie_seen = false;
        for instruction in instructions {
            let target = Self::near_target(&instruction);
            match instruction.mnemonic() {
                Mnemonic::Call => {
                    let target = target?;
                    if !cookie_seen {
                        if !self.is_cookie_init(target) {
                            return None;
                        }
                        cookie_seen = true;
                    } else {
                        return Some(target);
                    }
                }
                Mnemonic::Jmp if cookie_seen => return target,
                Mnemonic::Ret | Mnemonic::Jmp => return None,
                _ => {}
            }
        }
        None
    }

    /// `_DllMainCRTStartup`: `cmp edx, 1`, the cookie setup, then a jump to
    /// `dllmain_dispatch`. Returns the dispatcher and, when its shape is
    /// recognised, the DLL's DllMain.
    fn dll_main_crt_startup(&mut self, entry: u64) -> Option<(u64, Option<u64>)> {
        let instructions = self.decode(entry, 0x100, MAX_STUB_INSTRUCTIONS);
        let mut reason_check = false;
        let mut cookie = false;
        let mut dispatch = None;
        for instruction in &instructions {
            match instruction.mnemonic() {
                Mnemonic::Cmp
                    if instruction.op0_kind() == OpKind::Register
                        && instruction.op0_register() == Register::EDX
                        && instruction.op1_kind() != OpKind::Register
                        && instruction.immediate(1) == 1 =>
                {
                    reason_check = true;
                }
                Mnemonic::Call => {
                    if let Some(target) = Self::near_target(instruction)
                        && self.is_cookie_init(target)
                    {
                        cookie = true;
                    }
                }
                Mnemonic::Jmp => {
                    dispatch = Self::near_target(instruction);
                    if !(reason_check && cookie) {
                        // A short forward branch inside the stub is a jcc,
                        // not this jmp; an unconditional jmp ends the stub.
                        return None;
                    }
                    break;
                }
                Mnemonic::Ret => return None,
                _ => {}
            }
        }
        let dispatch = dispatch?;
        Some((dispatch, self.dll_main_in_dispatch(dispatch)))
    }

    /// In `dllmain_dispatch`, DllMain is called with the entry's reason, after
    /// `dllmain_crt_dispatch`; when attach fails, DllMain is called first with
    /// reason 0 (`xor edx, edx`), then `dllmain_crt_dispatch` with reason 0.
    fn dll_main_in_dispatch(&mut self, dispatch: u64) -> Option<u64> {
        let calls: Vec<(u64, bool)> = self
            .events(dispatch, MAX_FUNCTION_INSTRUCTIONS)
            .into_iter()
            .filter_map(|event| event.direct.map(|target| (target, event.edx_zero)))
            .collect();
        let first = calls.iter().position(|&(_, zero)| zero)?;
        let dll_main = calls[first].0;
        let crt_dispatch = calls[first + 1..]
            .iter()
            .find(|&&(target, zero)| zero && target != dll_main)?
            .0;
        let called = calls[..first]
            .iter()
            .position(|&(target, zero)| target == dll_main && !zero)?;
        calls[..called]
            .iter()
            .any(|&(target, zero)| target == crt_dispatch && !zero)
            .then_some(dll_main)
    }

    /// `mainCRTStartup` and its kin: `sub rsp; call __security_init_cookie;
    /// add rsp; jmp __scrt_common_main_seh`.
    fn exe_crt_startup(&mut self, entry: u64, gui: bool) -> Option<Startup> {
        let instructions = self.decode(entry, 0x40, 6);
        let mut cookie = false;
        let mut main = None;
        for instruction in &instructions {
            match instruction.mnemonic() {
                Mnemonic::Call => {
                    let target = Self::near_target(instruction)?;
                    if cookie || !self.is_cookie_init(target) {
                        return None;
                    }
                    cookie = true;
                }
                Mnemonic::Jmp if cookie => {
                    main = Self::near_target(instruction);
                    break;
                }
                Mnemonic::Sub | Mnemonic::Add => {}
                _ => return None,
            }
        }
        let main = main?;
        Some(Startup {
            user: self.program_main(main, gui),
        })
    }

    fn program_main(&mut self, common: u64, gui: bool) -> Option<(u64, &'static str, String)> {
        let events = self.events(common, MAX_FUNCTION_INSTRUCTIONS);
        // Rule A (UCRT invoke_main): the command line or argv getters, then
        // the call of the program's main function.
        const WIDE_WINMAIN: [&str; 2] = [
            "_get_wide_winmain_command_line",
            "_o__get_wide_winmain_command_line",
        ];
        const NARROW_WINMAIN: [&str; 2] = [
            "_get_narrow_winmain_command_line",
            "_o__get_narrow_winmain_command_line",
        ];
        const WIDE_ARGS: [&str; 6] = [
            "__p___wargv",
            "_o___p___wargv",
            "_get_initial_wide_environment",
            "_o__get_initial_wide_environment",
            "__p___argc",
            "_o___p___argc",
        ];
        const NARROW_ARGS: [&str; 6] = [
            "__p___argv",
            "_o___p___argv",
            "_get_initial_narrow_environment",
            "_o__get_initial_narrow_environment",
            "__p___argc",
            "_o___p___argc",
        ];
        let mut last = None;
        for (index, event) in events.iter().enumerate() {
            let Some(import) = event.import.as_deref() else {
                continue;
            };
            let kind = if WIDE_WINMAIN.contains(&import) {
                Some("wWinMain")
            } else if NARROW_WINMAIN.contains(&import) {
                Some("WinMain")
            } else if WIDE_ARGS[..4].contains(&import) {
                Some("wmain")
            } else if NARROW_ARGS[..4].contains(&import) {
                Some("main")
            } else if WIDE_ARGS[4..].contains(&import) {
                // __p___argc alone does not say narrow or wide.
                last.as_ref().map(|(_, kind, _)| *kind)
            } else {
                None
            };
            if let Some(kind) = kind {
                last = Some((index, kind, import.to_owned()));
            }
        }
        if let Some((index, kind, import)) = last {
            let following = events[index + 1..]
                .iter()
                .take(12)
                .find(|event| event.instruction.mnemonic() == Mnemonic::Call);
            if let Some(Event {
                direct: Some(target),
                ..
            }) = following
            {
                let image_base_passed = matches!(kind, "WinMain" | "wWinMain")
                    .then(|| self.loads_image_base(&events[index + 1..]))
                    .unwrap_or(true);
                if image_base_passed {
                    return Some((
                        *target,
                        kind,
                        format!(
                            "the first call after the CRT's {import} call in \
                             __scrt_common_main_seh{}",
                            if matches!(kind, "WinMain" | "wWinMain") {
                                ", with the image base as hInstance"
                            } else {
                                ""
                            }
                        ),
                    ));
                }
            }
        }
        // Rule B (msvcrt-style __tmainCRTStartup): the direct call whose
        // result is passed to exit.
        const EXIT: [&str; 6] = ["exit", "_exit", "_cexit", "_c_exit", "_o_exit", "_o__exit"];
        let wide = if self.imports.has(&["__wgetmainargs", "_wcmdln"]) {
            true
        } else if self.imports.has(&["__getmainargs", "_acmdln"]) {
            false
        } else {
            return None;
        };
        let _ = gui;
        for (index, event) in events.iter().enumerate() {
            let Some(target) = event.direct else {
                continue;
            };
            let exits = events[index + 1..].iter().take(8).any(|later| {
                later
                    .import
                    .as_deref()
                    .is_some_and(|import| EXIT.contains(&import))
            });
            let stores_result = events.get(index + 1).is_some_and(|next| {
                next.instruction.mnemonic() == Mnemonic::Mov
                    && next.instruction.op_count() == 2
                    && next.instruction.op1_kind() == OpKind::Register
                    && matches!(next.instruction.op1_register(), Register::EAX)
            });
            if exits && stores_result {
                // WinMain takes the image base as hInstance; main takes argc.
                let winmain = self.loads_image_base(&events[index.saturating_sub(8)..index]);
                let kind = match (winmain, wide) {
                    (true, true) => "wWinMain",
                    (true, false) => "WinMain",
                    (false, true) => "wmain",
                    (false, false) => "main",
                };
                return Some((
                    target,
                    kind,
                    format!(
                        "the call whose result the CRT passes to exit{}, in a CRT that imports {}",
                        if winmain {
                            ", with the image base as hInstance"
                        } else {
                            ""
                        },
                        if wide {
                            "__wgetmainargs or _wcmdln"
                        } else {
                            "__getmainargs or _acmdln"
                        }
                    ),
                ));
            }
        }
        None
    }

    fn loads_image_base(&self, events: &[Event]) -> bool {
        events.iter().take(12).any(|event| {
            let instruction = &event.instruction;
            (instruction.mnemonic() == Mnemonic::Lea
                && instruction.is_ip_rel_memory_operand()
                && instruction.ip_rel_memory_address() == self.image_base)
                || (0..instruction.op_count()).any(|operand| {
                    matches!(
                        instruction.op_kind(operand),
                        OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64
                    ) && instruction.immediate(operand) == self.image_base
                })
        })
    }
}

/// The entry names of a PE file, without the checksum, digest and resource
/// work of a full report. For find_function's role lookup.
pub fn read_for_lookup(path: &Path) -> anyhow::Result<Vec<EntryName>> {
    Ok(super::read_light(path)?.entry_points)
}

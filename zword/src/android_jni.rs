//! Evidence for a selected conventional JNI export. Runtime registration and
//! class-loader selection are outside the static proof.

use crate::android_jni_ioctl::{self, AndroidIoctlEvidence};
use crate::dex::{self, DalvikReferences, DexDefinedMethod, DexMethodId, DexName, DexStatus};
use object::read::elf::{FileHeader, ProgramHeader, SectionHeader, Sym};
use object::{LittleEndian, ReadRef, elf};
use serde::{Deserialize, Serialize};

const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_TABLE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SECTIONS: u16 = 4096;
const MAX_SEGMENTS: u16 = 1024;

pub struct BindingInput<'a> {
    pub dex_member: &'a str,
    pub elf_member: &'a str,
    pub class_index: usize,
    pub method_index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingStatus {
    Complete,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeResolution {
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindingEvidence {
    /// Complete covers only the selected static declaration, loader, and export.
    pub status: BindingStatus,
    pub diagnostic: Option<String>,
    pub runtime_resolution: RuntimeResolution,
    pub declaration: Option<DeclaredSignature>,
    pub loader: Option<LoaderEvidence>,
    pub candidate: Option<NativeCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android_ioctl: Option<AndroidIoctlEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclaredSignature {
    pub class_index: usize,
    pub class_def_offset: usize,
    pub method: DexDefinedMethod,
    pub prototype: String,
    pub return_type: String,
    pub jni_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoaderEvidence {
    pub method_index: u32,
    pub library: String,
    pub code_file_offset: usize,
    pub code_bytes: Vec<u8>,
    pub literal: DexName,
    pub callee: DexMethodId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeCandidate {
    pub abi: String,
    pub symbol: String,
    pub address: String,
    pub size: u64,
    pub symbol_file_offset: u64,
    pub symbol_name_file_offset: u64,
    pub code_file_offset: u64,
    pub entry_bytes: Vec<u8>,
}

struct Refusal(BindingStatus, &'static str);

fn unsupported(reason: &'static str) -> Refusal {
    Refusal(BindingStatus::Unsupported, reason)
}

fn failed(reason: &'static str) -> Refusal {
    Refusal(BindingStatus::Failed, reason)
}

/// Build evidence from the selected, already verified DEX and ELF bytes.
/// The caller authenticates archive origins and ensures both members share
/// the same parent. A complete result does not select a runtime implementation.
pub fn build(dex_bytes: &[u8], elf_bytes: &[u8], input: BindingInput<'_>) -> BindingEvidence {
    let mut evidence = BindingEvidence {
        status: BindingStatus::Complete,
        diagnostic: None,
        runtime_resolution: RuntimeResolution::Unknown,
        declaration: None,
        loader: None,
        candidate: None,
        android_ioctl: None,
    };
    if let Err(Refusal(status, reason)) = build_selected(dex_bytes, elf_bytes, input, &mut evidence)
    {
        evidence.status = status;
        evidence.diagnostic = Some(reason.into());
    }
    evidence
}

fn canonical_dex_member(member: &str) -> bool {
    member == "classes.dex"
        || member
            .strip_prefix("classes")
            .and_then(|suffix| suffix.strip_suffix(".dex"))
            .is_some_and(|number| {
                !number.starts_with('0')
                    && number.bytes().all(|byte| byte.is_ascii_digit())
                    && number.parse::<u32>().is_ok_and(|value| value >= 2)
            })
}

fn build_selected(
    dex_bytes: &[u8],
    elf_bytes: &[u8],
    input: BindingInput<'_>,
    evidence: &mut BindingEvidence,
) -> Result<(), Refusal> {
    if dex_bytes.len() > MAX_INPUT_BYTES || elf_bytes.len() > MAX_INPUT_BYTES {
        return Err(unsupported("selected JNI input exceeds the byte budget"));
    }
    if !canonical_dex_member(input.dex_member) {
        return Err(unsupported("expected a canonical root classes*.dex member"));
    }
    let class = dex::jni_class_methods(dex_bytes, input.class_index, input.method_index).map_err(
        |(status, issue)| match status {
            DexStatus::Unsupported => unsupported(issue.message),
            _ => failed(issue.message),
        },
    )?;
    let chosen = class
        .declaration
        .as_ref()
        .ok_or_else(|| unsupported("selected method ID is absent from the declaring class"))?;
    if chosen.access_flags & 0x100 == 0 {
        return Err(unsupported("selected DEX declaration lacks ACC_NATIVE"));
    }
    if chosen.code_item_offset.is_some() || chosen.access_flags & 0x400 != 0 {
        return Err(failed(
            "native declaration has conflicting code or access flags",
        ));
    }

    let refs = DalvikReferences::parse(dex_bytes).map_err(failed)?;
    refs.method(input.method_index, chosen.encoded_method_offset)
        .map_err(failed)?;
    let declaration = declared_signature(input.class_index, class.class_def_offset, chosen)?;
    let method_name = &chosen.method.name.value;
    let class_name = &chosen.method.class_descriptor.value;
    evidence.declaration = Some(declaration);
    let symbol = named_export(class_name, method_name)
        .ok_or_else(|| unsupported("unsupported JNI class or method spelling"))?;
    if class.overloaded {
        return Err(unsupported("overloaded JNI short name is ambiguous"));
    }

    if class.multiple_initializers {
        return Err(unsupported("multiple class initializers are ambiguous"));
    }
    let initializer = class
        .initializer
        .as_ref()
        .ok_or_else(|| unsupported("class lacks a direct constant library initializer"))?;
    let loader = constant_loader(dex_bytes, &refs, input.class_index, initializer)?;
    let abi = selected_abi(input.elf_member, &loader.library);
    evidence.loader = Some(loader);
    let (abi, machine) = abi?;
    let candidate = export_at(elf_bytes, abi, machine, symbol)?;
    evidence.android_ioctl = android_jni_ioctl::prove(elf_bytes, &candidate);
    evidence.candidate = Some(candidate);
    Ok(())
}

fn jni_primitive(descriptor: &str) -> Option<&'static str> {
    match descriptor {
        "V" => Some("void"),
        "Z" => Some("jboolean"),
        "B" => Some("jbyte"),
        "C" => Some("jchar"),
        "S" => Some("jshort"),
        "I" => Some("jint"),
        "J" => Some("jlong"),
        "F" => Some("jfloat"),
        "D" => Some("jdouble"),
        _ => None,
    }
}

fn full_name(value: &DexName) -> bool {
    !value.truncated && !value.lossy
}

fn declared_signature(
    class_index: usize,
    class_def_offset: usize,
    method: &DexDefinedMethod,
) -> Result<DeclaredSignature, Refusal> {
    let id = &method.method;
    if !full_name(&id.name)
        || !full_name(&id.class_descriptor)
        || !full_name(&id.return_descriptor)
        || id.parameter_count != id.parameter_types.len()
        || id.parameter_types.iter().any(|p| !full_name(&p.descriptor))
    {
        return Err(unsupported("incomplete DEX prototype or name"));
    }
    let ret = jni_primitive(&id.return_descriptor.value)
        .ok_or_else(|| unsupported("selected JNI proof supports primitive types"))?;
    let mut parameters = vec!["JNIEnv*"];
    parameters.push(if method.access_flags & 8 != 0 {
        "jclass"
    } else {
        "jobject"
    });
    let mut prototype = String::from("(");
    for parameter in &id.parameter_types {
        let descriptor = &parameter.descriptor.value;
        let kind = jni_primitive(descriptor)
            .filter(|_| descriptor != "V")
            .ok_or_else(|| unsupported("selected JNI proof supports primitive argument types"))?;
        prototype.push_str(descriptor);
        parameters.push(kind);
    }
    prototype.push(')');
    prototype.push_str(&id.return_descriptor.value);
    Ok(DeclaredSignature {
        class_index,
        class_def_offset,
        method: method.clone(),
        prototype,
        return_type: ret.into(),
        jni_signature: format!("{ret} ({})", parameters.join(", ")),
    })
}

fn named_export(class: &str, method: &str) -> Option<String> {
    let class = class.strip_prefix('L')?.strip_suffix(';')?;
    let identifiable = |name: &str| {
        name.as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$'))
    };
    if !identifiable(method) || !class.split('/').all(identifiable) || method.contains('/') {
        return None;
    }
    let mut export = String::from("Java_");
    for (i, part) in [class, method].into_iter().enumerate() {
        if i != 0 {
            export.push('_');
        }
        for byte in part.bytes() {
            match byte {
                b'/' => export.push('_'),
                b'_' => export.push_str("_1"),
                b'$' => export.push_str("_00024"),
                byte if byte.is_ascii_alphanumeric() => export.push(char::from(byte)),
                _ => return None,
            }
        }
    }
    (export.len() <= 512).then_some(export)
}

fn constant_loader(
    bytes: &[u8],
    refs: &DalvikReferences<'_>,
    class: usize,
    initializer: &DexDefinedMethod,
) -> Result<LoaderEvidence, Refusal> {
    let m = &initializer.method;
    if !matches!(initializer.kind, dex::DexMethodKind::Direct)
        || initializer.access_flags & 0x10008 != 0x10008
        || m.parameter_count != 0
        || m.return_descriptor.value != "V"
    {
        return Err(unsupported(
            "class initializer does not have the expected static prototype",
        ));
    }
    let page = dex::method_instructions(bytes, class, m.index, 0, 8);
    if let Some(issue) = page.issue {
        return Err(match page.status {
            DexStatus::Unsupported => unsupported(issue.message),
            _ => failed(issue.message),
        });
    }
    let item = page
        .code_item
        .ok_or_else(|| unsupported("class initializer has no DEX code"))?;
    let raw = page
        .instructions
        .ok_or_else(|| unsupported("class initializer has no decoded DEX instructions"))?;
    let [literal, invoke, ret] = raw.items.as_slice() else {
        return Err(unsupported(
            "class initializer is outside the literal-load proof",
        ));
    };
    if raw.next_unit_start.is_some()
        || raw.total_code_units != item.instruction_code_units
        || item.tries_size != 0
        || item.ins_size != 0
        || item.outs_size == 0
        || !matches!(literal.opcode_unit as u8, 0x1a | 0x1b)
        || ret.opcode_unit != 0x000e
    {
        return Err(unsupported(
            "class initializer is outside the literal-load proof",
        ));
    }
    let register = literal.opcode_unit >> 8;
    let args = bytes
        .get(invoke.file_offset + 4..invoke.file_offset + 6)
        .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
        .map(u16::from_le_bytes)
        .ok_or_else(|| failed("missing Dalvik invoke register bytes"))?;
    let same_register = match invoke.opcode_unit as u8 {
        0x71 => (invoke.opcode_unit >> 12) == 1 && (args & 15) == register,
        0x77 => (invoke.opcode_unit >> 8) == 1 && args == register,
        _ => false,
    };
    if !same_register || register >= item.registers_size {
        return Err(unsupported(
            "library literal does not flow into one static invoke argument",
        ));
    }
    let name_index = literal
        .index
        .as_ref()
        .filter(|index| matches!(index.kind, dex::DexIndexKind::String))
        .ok_or_else(|| failed("missing original Dalvik loader string index"))?;
    let target_index = invoke
        .index
        .as_ref()
        .filter(|index| matches!(index.kind, dex::DexIndexKind::Method))
        .ok_or_else(|| failed("missing original Dalvik loader method index"))?;
    let literal = refs
        .string(name_index.value, literal.file_offset)
        .map_err(failed)?;
    let callee = refs.method_id(target_index.value).map_err(failed)?;
    refs.method(callee.index, invoke.file_offset)
        .map_err(failed)?;
    if callee.class_descriptor.value != "Ljava/lang/System;"
        || callee.name.value != "loadLibrary"
        || callee.return_descriptor.value != "V"
        || callee.parameter_count != 1
        || callee.parameter_types[0].descriptor.value != "Ljava/lang/String;"
    {
        return Err(unsupported(
            "literal invoke is not System.loadLibrary(String): void",
        ));
    }
    if !full_name(&literal)
        || literal.value.is_empty()
        || literal.value.len() > 128
        || !literal
            .value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(unsupported(
            "library name is outside the exact literal proof",
        ));
    }
    let code_start = item.instruction_bytes_offset;
    let code_end = code_start + 2 * item.instruction_code_units;
    Ok(LoaderEvidence {
        method_index: m.index,
        library: literal.value.clone(),
        code_file_offset: code_start,
        code_bytes: bytes[code_start..code_end].to_vec(),
        literal,
        callee,
    })
}

fn selected_abi<'a>(member: &'a str, library: &str) -> Result<(&'a str, elf::Machine), Refusal> {
    let (abi, filename) = member
        .strip_prefix("lib/")
        .and_then(|member| member.split_once('/'))
        .ok_or_else(|| unsupported("expected an exact lib/<ABI>/lib<name>.so member"))?;
    if filename != format!("lib{library}.so") {
        return Err(unsupported(
            "ELF member does not match the exact library literal",
        ));
    }
    match abi {
        "arm64-v8a" => Ok((abi, elf::EM_AARCH64)),
        "x86_64" => Ok((abi, elf::EM_X86_64)),
        _ => Err(unsupported("ABI is outside the selected static JNI proof")),
    }
}

fn export_at(
    bytes: &[u8],
    abi: &str,
    machine: elf::Machine,
    name: String,
) -> Result<NativeCandidate, Refusal> {
    let endian = LittleEndian;
    if bytes.get(..6) != Some(b"\x7fELF\x02\x01") {
        return Err(unsupported(
            "selected library is not a little-endian ELF64 image",
        ));
    }
    let header = elf::FileHeader64::<LittleEndian>::parse(bytes)
        .map_err(|_| failed("invalid ELF64 header"))?;
    if !header.is_little_endian()
        || header.e_machine(endian) != machine
        || header.e_type(endian) != elf::ET_DYN
    {
        return Err(unsupported(
            "ELF machine, byte order, or type does not match the selected ABI",
        ));
    }
    if !(1..=MAX_SECTIONS).contains(&header.e_shnum(endian))
        || !(1..=MAX_SEGMENTS).contains(&header.e_phnum(endian))
    {
        return Err(unsupported(
            "ELF tables are absent or exceed the JNI proof limits",
        ));
    }
    let sections = header
        .section_headers(endian, bytes)
        .map_err(|_| failed("invalid ELF section table"))?;
    let mut dynsym = sections
        .iter()
        .enumerate()
        .filter(|(_, section)| section.sh_type(endian) == elf::SHT_DYNSYM);
    let (table_index, table) = dynsym
        .next()
        .ok_or_else(|| unsupported("ELF has no original dynamic symbol table"))?;
    if dynsym.next().is_some() {
        return Err(unsupported("ELF contains multiple dynamic symbol tables"));
    }
    let strings = sections
        .get(table.sh_link(endian) as usize)
        .filter(|section| section.sh_type(endian) == elf::SHT_STRTAB)
        .ok_or_else(|| failed("invalid dynamic symbol string table"))?;
    if table.sh_size(endian) > MAX_TABLE_BYTES || strings.sh_size(endian) > MAX_TABLE_BYTES {
        return Err(unsupported(
            "ELF dynamic symbol or string table exceeds the JNI proof limit",
        ));
    }
    let row_size = std::mem::size_of::<elf::Sym64<LittleEndian>>() as u64;
    if table.sh_entsize(endian) != row_size || !table.sh_size(endian).is_multiple_of(row_size) {
        return Err(failed("invalid dynamic symbol entry size"));
    }
    let rows = bytes
        .read_slice_at::<elf::Sym64<LittleEndian>>(
            table.sh_offset(endian),
            (table.sh_size(endian) / row_size) as usize,
        )
        .map_err(|_| failed("invalid original dynamic symbol bytes"))?;
    let string_bytes = bytes
        .read_bytes_at(strings.sh_offset(endian), strings.sh_size(endian))
        .map_err(|_| failed("invalid original dynamic string bytes"))?;
    let mut found = None;
    for (index, symbol) in rows.iter().enumerate() {
        let name_index = symbol.st_name(endian) as usize;
        let rest = string_bytes
            .get(name_index..)
            .filter(|rest| !rest.is_empty())
            .ok_or_else(|| failed("invalid dynamic symbol name offset"))?;
        if rest
            .strip_prefix(name.as_bytes())
            .is_none_or(|suffix| suffix.first() != Some(&0))
        {
            continue;
        }
        if found.replace((index, name_index, symbol)).is_some() {
            return Err(unsupported("ambiguous exact JNI dynamic symbol name"));
        }
    }
    let (index, name_index, symbol) =
        found.ok_or_else(|| unsupported("no exact short JNI export in the selected library"))?;
    let address = symbol.st_value(endian);
    let size = symbol.st_size(endian);
    let section = symbol
        .st_shndx(endian)
        .index()
        .and_then(|index| sections.get(usize::from(index)));
    if symbol.st_type() != elf::STT_FUNC
        || symbol.st_bind() != elf::STB_GLOBAL
        || symbol.st_other().visibility() != elf::STV_DEFAULT
        || symbol.st_shndx(endian) == elf::SHN_UNDEF
        || size == 0
    {
        return Err(unsupported(
            "named JNI symbol is not a defined visible global function",
        ));
    }
    let section =
        section.ok_or_else(|| unsupported("JNI export lacks an original code section"))?;
    let mut versions = sections.iter().filter(|section| {
        section.sh_type(endian) == elf::SHT_GNU_VERSYM
            && section.sh_link(endian) as usize == table_index
    });
    if let Some(version) = versions.next() {
        let version_at = version
            .sh_offset(endian)
            .checked_add(2 * index as u64)
            .filter(|_| 2 * (index as u64 + 1) <= version.sh_size(endian))
            .ok_or_else(|| failed("invalid JNI symbol version row"))?;
        if versions.next().is_some()
            || bytes
                .read_bytes_at(version_at, 2)
                .map_err(|_| failed("invalid JNI symbol version bytes"))?
                != [1, 0]
        {
            return Err(unsupported(
                "JNI export version or visibility is outside the proof",
            ));
        }
    }
    let flags = section.sh_flags(endian);
    let required = elf::SHF_ALLOC | elf::SHF_EXECINSTR;
    if section.sh_type(endian) != elf::SHT_PROGBITS
        || flags & required != required
        || flags.contains(elf::SHF_COMPRESSED)
    {
        return Err(unsupported(
            "JNI export is outside original executable section bytes",
        ));
    }
    let section_delta = address
        .checked_sub(section.sh_addr(endian))
        .filter(|delta| {
            delta
                .checked_add(size)
                .is_some_and(|end| end <= section.sh_size(endian))
        })
        .ok_or_else(|| unsupported("JNI symbol extent is outside its original code section"))?;
    let code_file_offset = section
        .sh_offset(endian)
        .checked_add(section_delta)
        .ok_or_else(|| failed("JNI code offset overflows"))?;
    let segments = header
        .program_headers(endian, bytes)
        .map_err(|_| failed("invalid ELF program headers"))?;
    let mut mapped = segments
        .iter()
        .filter(|seg| seg.p_type(endian) == elf::PT_LOAD && seg.p_flags(endian).contains(elf::PF_X))
        .filter_map(|seg| {
            let delta = address.checked_sub(seg.p_vaddr(endian))?;
            let end = delta.checked_add(size)?;
            (end <= seg.p_filesz(endian) && end <= seg.p_memsz(endian))
                .then(|| seg.p_offset(endian).checked_add(delta))
                .flatten()
        });
    if mapped.next() != Some(code_file_offset) || mapped.next().is_some() {
        return Err(unsupported(
            "JNI symbol section and executable LOAD mapping disagree",
        ));
    }
    let code = bytes
        .read_bytes_at(code_file_offset, size)
        .map_err(|_| failed("truncated original JNI code bytes"))?;
    Ok(NativeCandidate {
        abi: abi.into(),
        symbol: name,
        address: format!("0x{address:x}"),
        size,
        symbol_file_offset: table.sh_offset(endian) + row_size * index as u64,
        symbol_name_file_offset: strings.sh_offset(endian) + name_index as u64,
        code_file_offset,
        entry_bytes: code[..code.len().min(16)].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_members_and_jni_short_names() {
        assert!(canonical_dex_member("classes14.dex"));
        assert!(canonical_dex_member("classes.dex"));
        for name in [
            "classes01.dex",
            "classes1.dex",
            "nested/classes.dex",
            "classes+.dex",
        ] {
            assert!(!canonical_dex_member(name), "{name}");
        }
        assert_eq!(
            named_export("Lcom/acme/Foo_Bar$Impl;", "f_n").as_deref(),
            Some("Java_com_acme_Foo_1Bar_00024Impl_f_1n"),
        );
        assert_ne!(
            named_export("Lone/Example;", "call"),
            named_export("Ltwo/Example;", "call"),
        );
        assert!(named_export("Linvalid;", "foo/bar").is_none());
        assert!(selected_abi("lib/arm64-v8a/libtermux.so", "termux").is_ok());
        assert!(selected_abi("lib/arm64-v8a/other/libtermux.so", "termux").is_err());
        assert!(selected_abi("lib/arm64-v8a/libnottermux.so", "termux").is_err());
    }
}

//! Static class-file inventory and JVM instruction decoding.
//! https://docs.oracle.com/javase/specs/jvms/se26/html/jvms-4.html
//! https://docs.oracle.com/javase/specs/jvms/se26/html/jvms-6.html

use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};

pub const MAX_METHODS: usize = 64;
pub const MAX_INSTRUCTIONS: usize = 256;
const MAX_NAME_UNITS: usize = 256;
const MAX_SWITCH_CASES: usize = 16;
const MAX_SEMANTIC_SWITCH_CASES: usize = 96;
const MAX_EXCEPTION_ENTRIES: usize = 64;
const MAX_BOOTSTRAP_ARGUMENTS: usize = 64;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "status", content = "message")]
pub enum JvmError {
    Malformed(String),
    Unsupported(String),
}

impl std::fmt::Display for JvmError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(message) => write!(formatter, "malformed JVM class: {message}"),
            Self::Unsupported(message) => write!(formatter, "unsupported JVM class: {message}"),
        }
    }
}

impl std::error::Error for JvmError {}

#[derive(Debug, Clone, Serialize)]
pub struct JvmClass {
    pub major_version: u16,
    pub minor_version: u16,
    pub constant_pool_count: u16,
    pub constant_pool_end: usize,
    pub constant_pool_tags: std::collections::BTreeMap<&'static str, u16>,
    pub access_flags: u16,
    pub class_name: JvmName,
    pub super_name: Option<JvmName>,
    pub interface_count: u16,
    pub field_count: u16,
    pub method_count: usize,
    pub methods: Vec<JvmMethod>,
    /// The next zero-based method index.
    pub next_offset: Option<usize>,
    pub scope: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JvmName {
    pub constant_pool_index: u16,
    pub file_offset: usize,
    pub byte_length: usize,
    pub value: String,
    pub truncated: bool,
    pub lossy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JvmMethod {
    pub index: usize,
    pub file_offset: usize,
    pub name: JvmName,
    pub descriptor: JvmName,
    pub access_flags: u16,
    pub code: Option<JvmCode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JvmCode {
    pub file_offset: usize,
    pub byte_length: usize,
    pub max_stack: u16,
    pub max_locals: u16,
    pub exception_table_offset: usize,
    pub exception_table_count: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JvmExceptionEntry {
    pub file_offset: usize,
    pub start_offset: usize,
    pub end_offset: usize,
    pub handler_offset: usize,
    pub catch_type_index: u16,
    pub catch_type: Option<JvmName>,
}

pub(crate) struct JvmPseudocodeInput<'a> {
    pub method: JvmMethod,
    pub instructions: Vec<JvmInstruction>,
    pub decoded_bytes: usize,
    pub error: Option<JvmError>,
    pub refs: JvmReferences<'a>,
    pub signature: JvmSignature,
    pub exceptions: Vec<JvmExceptionEntry>,
    pub exceptions_limited: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum JvmValueKind {
    Int,
    Long,
    Float,
    Double,
    Reference,
}

impl JvmValueKind {
    pub(crate) fn slots(self) -> usize {
        match self {
            Self::Long | Self::Double => 2,
            _ => 1,
        }
    }
}

pub(crate) struct JvmSignature {
    pub parameters: Vec<JvmValueKind>,
    pub result: Option<JvmValueKind>,
}

pub(crate) struct JvmReferences<'a> {
    pool: Arc<Pool<'a>>,
}

pub(crate) enum JvmConstantValue {
    Integer(i32),
    FloatBits(u32),
    Long(i64),
    DoubleBits(u64),
    String(JvmName),
    Class(JvmName),
}

pub(crate) struct JvmMemberRef {
    pub owner: JvmName,
    pub name: JvmName,
    pub descriptor: JvmName,
    pub interface: bool,
}

pub(crate) struct JvmDynamicSite {
    pub is_constant: bool,
    pub name: JvmName,
    pub descriptor: JvmName,
    pub signature: JvmSignature,
    pub bootstrap_index: u16,
    pub bootstrap_file_offset: usize,
    pub bootstrap: JvmHandle,
    pub arguments: Vec<JvmBootstrapArgument>,
}

pub(crate) struct JvmHandle {
    pub index: u16,
    pub reference_kind: u8,
    pub target_index: u16,
    pub owner: JvmName,
    pub name: JvmName,
    pub descriptor: JvmName,
    pub signature: Option<JvmSignature>,
}

pub(crate) enum JvmBootstrapArgument {
    Constant {
        index: u16,
        value: JvmConstantValue,
    },
    MethodType {
        index: u16,
        descriptor: JvmName,
        signature: JvmSignature,
    },
    Handle(JvmHandle),
    Dynamic {
        index: u16,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct JvmInstructionPage {
    pub method: Option<JvmMethod>,
    pub instructions: Vec<JvmInstruction>,
    /// The next byte offset relative to the start of the method's Code array.
    pub next_offset: Option<usize>,
    pub error: Option<JvmError>,
    pub scope: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct JvmInstruction {
    pub offset: usize,
    pub file_offset: usize,
    pub byte_length: usize,
    pub opcode: u8,
    pub mnemonic: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operand: Option<JvmOperand>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum JvmOperand {
    ConstantPool {
        index: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        extra: Option<u8>,
    },
    Local {
        index: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        increment: Option<i16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        wide_mnemonic: Option<&'static str>,
    },
    Immediate {
        value: i16,
    },
    Branch {
        displacement: i32,
        target_offset: i64,
    },
    Switch {
        default_target_offset: i64,
        case_count: usize,
        cases: Vec<JvmSwitchCase>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct JvmSwitchCase {
    pub key: i32,
    pub target_offset: i64,
}

fn malformed(offset: usize, message: &str) -> JvmError {
    JvmError::Malformed(format!("{message} at file offset {offset:#x}"))
}

struct Reader<'a> {
    bytes: &'a [u8],
    origin: usize,
    cursor: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], origin: usize) -> Self {
        Self {
            bytes,
            origin,
            cursor: 0,
        }
    }

    fn offset(&self) -> usize {
        self.origin + self.cursor
    }

    fn has_data(&self) -> bool {
        self.cursor < self.bytes.len()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], JvmError> {
        let end = self
            .cursor
            .checked_add(len)
            .ok_or_else(|| malformed(self.offset(), "invalid byte length"))?;
        let result = self
            .bytes
            .get(self.cursor..end)
            .ok_or_else(|| malformed(self.offset(), "truncated structure"))?;
        self.cursor = end;
        Ok(result)
    }

    fn u8(&mut self) -> Result<u8, JvmError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, JvmError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, JvmError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
}

#[derive(Clone, Copy)]
enum Constant<'a> {
    Empty,
    Utf8 { offset: usize, bytes: &'a [u8] },
    Class(u16),
    Raw { tag: u8, bytes: &'a [u8] },
}

struct Pool<'a> {
    entries: Vec<Constant<'a>>,
    counts: std::collections::BTreeMap<&'static str, u16>,
    major_version: u16,
    bootstrap_attribute: Option<(usize, &'a [u8])>,
    duplicate_bootstrap_attribute: Option<usize>,
    // Indexed methods share the borrowed attribute and parse its records on first use.
    bootstrap_records: OnceLock<Result<Vec<BootstrapRecord<'a>>, JvmError>>,
}

struct BootstrapRecord<'a> {
    file_offset: usize,
    handle: u16,
    arguments: &'a [u8],
}

impl<'a> Pool<'a> {
    fn parse(reader: &mut Reader<'a>, count: u16) -> Result<Self, JvmError> {
        if count == 0 {
            return Err(malformed(reader.offset() - 2, "zero constant_pool_count"));
        }
        let mut entries =
            Vec::with_capacity(usize::from(count).min(reader.bytes.len() - reader.cursor));
        let mut counts = std::collections::BTreeMap::new();
        entries.push(Constant::Empty);
        while entries.len() < usize::from(count) {
            let tag_offset = reader.offset();
            let tag = reader.u8()?;
            let (kind, size) = match tag {
                1 => ("Utf8", 0),
                3 => ("Integer", 4),
                4 => ("Float", 4),
                5 => ("Long", 8),
                6 => ("Double", 8),
                7 => ("Class", 0),
                8 => ("String", 2),
                9 => ("Fieldref", 4),
                10 => ("Methodref", 4),
                11 => ("InterfaceMethodref", 4),
                12 => ("NameAndType", 4),
                15 => ("MethodHandle", 3),
                16 => ("MethodType", 2),
                17 => ("Dynamic", 4),
                18 => ("InvokeDynamic", 4),
                19 => ("Module", 2),
                20 => ("Package", 2),
                _ => return Err(malformed(tag_offset, "invalid constant pool tag")),
            };
            let entry = match tag {
                1 => {
                    let length = usize::from(reader.u16()?);
                    let offset = reader.offset();
                    Constant::Utf8 {
                        offset,
                        bytes: reader.take(length)?,
                    }
                }
                7 => Constant::Class(reader.u16()?),
                _ => Constant::Raw {
                    tag,
                    bytes: reader.take(size)?,
                },
            };
            *counts.entry(kind).or_insert(0) += 1;
            entries.push(entry);
            if matches!(tag, 5 | 6) {
                if entries.len() == usize::from(count) {
                    return Err(malformed(tag_offset, "missing reserved constant pool slot"));
                }
                entries.push(Constant::Empty);
            }
        }
        Ok(Self {
            entries,
            counts,
            major_version: 0,
            bootstrap_attribute: None,
            duplicate_bootstrap_attribute: None,
            bootstrap_records: OnceLock::new(),
        })
    }

    fn utf8(&self, index: u16, field: usize) -> Result<(usize, &'a [u8]), JvmError> {
        match self.entries.get(usize::from(index)) {
            Some(Constant::Utf8 { offset, bytes }) => Ok((*offset, bytes)),
            _ => Err(malformed(field, "expected a Utf8 constant pool reference")),
        }
    }

    fn entry(&self, index: u16, offset: usize) -> Result<Constant<'a>, JvmError> {
        match self.entries.get(usize::from(index)) {
            Some(entry) if !matches!(entry, Constant::Empty) => Ok(*entry),
            _ => Err(malformed(offset, "invalid constant pool reference")),
        }
    }

    fn name(&self, index: u16, field: usize) -> Result<JvmName, JvmError> {
        let (offset, bytes) = self.utf8(index, field)?;
        let mut reader = Reader::new(bytes, offset);
        let mut units = Vec::with_capacity(bytes.len().min(MAX_NAME_UNITS + 1));
        while reader.has_data() && units.len() <= MAX_NAME_UNITS {
            units.push(modified_utf8_unit(&mut reader)?);
        }
        let truncated = units.len() > MAX_NAME_UNITS;
        if truncated {
            let splits_pair = matches!(units[MAX_NAME_UNITS - 1], 0xd800..=0xdbff)
                && matches!(units[MAX_NAME_UNITS], 0xdc00..=0xdfff);
            units.truncate(MAX_NAME_UNITS - usize::from(splits_pair));
        }
        let mut lossy = false;
        let value = char::decode_utf16(units)
            .map(|unit| {
                unit.unwrap_or_else(|_| {
                    lossy = true;
                    char::REPLACEMENT_CHARACTER
                })
            })
            .collect();
        Ok(JvmName {
            constant_pool_index: index,
            file_offset: offset,
            byte_length: bytes.len(),
            value,
            truncated,
            lossy,
        })
    }

    fn class_name(&self, index: u16, field: usize) -> Result<JvmName, JvmError> {
        match self.entries.get(usize::from(index)) {
            Some(Constant::Class(name)) => self.name(*name, field),
            _ => Err(malformed(field, "expected a Class constant pool reference")),
        }
    }

    fn bootstrap_record(
        &self,
        index: u16,
        offset: usize,
    ) -> Result<&BootstrapRecord<'a>, JvmError> {
        if let Some(duplicate) = self.duplicate_bootstrap_attribute {
            return Err(malformed(duplicate, "duplicate BootstrapMethods attribute"));
        }
        let (origin, info) = self
            .bootstrap_attribute
            .ok_or_else(|| malformed(offset, "missing BootstrapMethods attribute"))?;
        self.bootstrap_records
            .get_or_init(|| {
                let mut reader = Reader::new(info, origin);
                let count = usize::from(reader.u16()?);
                let mut records = Vec::with_capacity(count.min((info.len() - 2) / 4));
                for _ in 0..count {
                    let file_offset = reader.offset();
                    let handle = reader.u16()?;
                    let argument_count = usize::from(reader.u16()?);
                    records.push(BootstrapRecord {
                        file_offset,
                        handle,
                        arguments: reader.take(argument_count * 2)?,
                    });
                }
                if reader.has_data() {
                    return Err(malformed(
                        reader.offset(),
                        "trailing bytes in BootstrapMethods attribute",
                    ));
                }
                Ok(records)
            })
            .as_ref()
            .map_err(Clone::clone)?
            .get(usize::from(index))
            .ok_or_else(|| malformed(offset, "invalid bootstrap method index"))
    }
}

impl JvmReferences<'_> {
    pub(crate) fn is_dynamic_constant(&self, index: u16) -> bool {
        matches!(
            self.pool.entries.get(usize::from(index)),
            Some(Constant::Raw { tag: 17, .. })
        )
    }

    pub(crate) fn dynamic_site(
        &self,
        index: u16,
        offset: usize,
    ) -> Result<JvmDynamicSite, JvmError> {
        let Constant::Raw {
            tag: tag @ (17 | 18),
            bytes,
        } = self.pool.entry(index, offset)?
        else {
            return Err(malformed(
                offset,
                "expected a dynamic constant pool reference",
            ));
        };
        let is_constant = tag == 17;
        let minimum_version = if is_constant { 55 } else { 51 };
        if self.pool.major_version < minimum_version {
            return Err(malformed(
                offset,
                "dynamic reference requires a newer class file version",
            ));
        }
        let mut reference = Reader::new(bytes, offset);
        let bootstrap_index = reference.u16()?;
        let (name, descriptor) = self.name_and_type(reference.u16()?, offset)?;
        let signature = if is_constant {
            JvmSignature {
                parameters: Vec::new(),
                result: Some(self.field_kind(&descriptor, offset)?),
            }
        } else {
            self.method_signature(&descriptor, offset)?
        };
        let record = self.pool.bootstrap_record(bootstrap_index, offset)?;
        let argument_count = record.arguments.len() / 2;
        if argument_count > MAX_BOOTSTRAP_ARGUMENTS {
            return Err(JvmError::Unsupported(format!(
                "bootstrap method argument count {argument_count} exceeds {MAX_BOOTSTRAP_ARGUMENTS} at file offset {:#x}",
                record.file_offset
            )));
        }
        let bootstrap = self.handle(record.handle, record.file_offset)?;
        let mut arguments = Vec::with_capacity(argument_count);
        let mut reader = Reader::new(record.arguments, record.file_offset + 4);
        while reader.has_data() {
            let argument_offset = reader.offset();
            arguments.push(self.bootstrap_argument(reader.u16()?, argument_offset)?);
        }
        Ok(JvmDynamicSite {
            is_constant,
            name,
            descriptor,
            signature,
            bootstrap_index,
            bootstrap_file_offset: record.file_offset,
            bootstrap,
            arguments,
        })
    }

    fn bootstrap_argument(
        &self,
        index: u16,
        offset: usize,
    ) -> Result<JvmBootstrapArgument, JvmError> {
        match self.pool.entry(index, offset)? {
            Constant::Raw { tag: 15, .. } => {
                Ok(JvmBootstrapArgument::Handle(self.handle(index, offset)?))
            }
            Constant::Raw { tag: 16, bytes } => {
                let descriptor = self
                    .pool
                    .name(u16::from_be_bytes(bytes.try_into().unwrap()), offset)?;
                let signature = self.method_signature(&descriptor, offset)?;
                Ok(JvmBootstrapArgument::MethodType {
                    index,
                    descriptor,
                    signature,
                })
            }
            Constant::Raw { tag: 17, .. } => {
                if self.pool.major_version < 55 {
                    return Err(malformed(
                        offset,
                        "dynamic bootstrap argument requires a newer class file version",
                    ));
                }
                // A nested dynamic entry can lead back to this record.
                Ok(JvmBootstrapArgument::Dynamic { index })
            }
            _ => Ok(JvmBootstrapArgument::Constant {
                index,
                value: self.constant(index, offset)?,
            }),
        }
    }

    fn handle(&self, index: u16, offset: usize) -> Result<JvmHandle, JvmError> {
        let Constant::Raw { tag: 15, bytes } = self.pool.entry(index, offset)? else {
            return Err(malformed(
                offset,
                "expected a MethodHandle constant pool reference",
            ));
        };
        let mut reference = Reader::new(bytes, offset);
        let reference_kind = reference.u8()?;
        let target_index = reference.u16()?;
        let tags = match reference_kind {
            1..=4 => 9..=9,
            5 | 8 => 10..=10,
            6 | 7 if self.pool.major_version >= 52 => 10..=11,
            6 | 7 => 10..=10,
            9 => 11..=11,
            _ => return Err(malformed(offset, "invalid method handle reference kind")),
        };
        let member = self.member(target_index, offset, tags)?;
        let signature = if reference_kind <= 4 {
            self.field_kind(&member.descriptor, offset)?;
            None
        } else {
            let signature = self.method_signature(&member.descriptor, offset)?;
            let constructor = member.name.value == "<init>";
            if (reference_kind == 8) != constructor
                || member.name.value == "<clinit>"
                || (constructor && signature.result.is_some())
            {
                return Err(malformed(
                    offset,
                    "invalid method handle target name or constructor descriptor",
                ));
            }
            Some(signature)
        };
        Ok(JvmHandle {
            index,
            reference_kind,
            target_index,
            owner: member.owner,
            name: member.name,
            descriptor: member.descriptor,
            signature,
        })
    }

    pub(crate) fn constant(&self, index: u16, offset: usize) -> Result<JvmConstantValue, JvmError> {
        match self.pool.entry(index, offset)? {
            Constant::Class(_) => Ok(JvmConstantValue::Class(self.class(index, offset)?)),
            Constant::Raw { tag: 3, bytes } => Ok(JvmConstantValue::Integer(i32::from_be_bytes(
                bytes.try_into().unwrap(),
            ))),
            Constant::Raw { tag: 4, bytes } => Ok(JvmConstantValue::FloatBits(u32::from_be_bytes(
                bytes.try_into().unwrap(),
            ))),
            Constant::Raw { tag: 5, bytes } => Ok(JvmConstantValue::Long(i64::from_be_bytes(
                bytes.try_into().unwrap(),
            ))),
            Constant::Raw { tag: 6, bytes } => Ok(JvmConstantValue::DoubleBits(
                u64::from_be_bytes(bytes.try_into().unwrap()),
            )),
            Constant::Raw { tag: 8, bytes } => Ok(JvmConstantValue::String(
                self.pool
                    .name(u16::from_be_bytes(bytes.try_into().unwrap()), offset)?,
            )),
            Constant::Raw { tag: 15..=17, .. } => Err(JvmError::Unsupported(format!(
                "constant pool entry #{index} at file offset {offset:#x}"
            ))),
            _ => Err(malformed(
                offset,
                "expected a loadable constant pool reference",
            )),
        }
    }

    pub(crate) fn class(&self, index: u16, offset: usize) -> Result<JvmName, JvmError> {
        self.pool.class_name(index, offset)
    }

    pub(crate) fn field(
        &self,
        index: u16,
        offset: usize,
    ) -> Result<(JvmMemberRef, JvmValueKind), JvmError> {
        let member = self.member(index, offset, 9..=9)?;
        let kind = self.field_kind(&member.descriptor, offset)?;
        Ok((member, kind))
    }

    fn field_kind(&self, name: &JvmName, offset: usize) -> Result<JvmValueKind, JvmError> {
        let (origin, bytes) = self.pool.utf8(name.constant_pool_index, offset)?;
        let mut descriptor = Reader::new(bytes, origin);
        let kind = read_value_kind(&mut descriptor)?;
        finish_descriptor(&descriptor)?;
        Ok(kind)
    }

    pub(crate) fn method(
        &self,
        index: u16,
        offset: usize,
    ) -> Result<(JvmMemberRef, JvmSignature), JvmError> {
        let member = self.member(index, offset, 10..=11)?;
        let signature = self.method_signature(&member.descriptor, offset)?;
        Ok((member, signature))
    }

    fn method_signature(
        &self,
        descriptor: &JvmName,
        offset: usize,
    ) -> Result<JvmSignature, JvmError> {
        let (origin, bytes) = self.pool.utf8(descriptor.constant_pool_index, offset)?;
        read_signature(bytes, origin)
    }

    fn member(
        &self,
        index: u16,
        offset: usize,
        tags: std::ops::RangeInclusive<u8>,
    ) -> Result<JvmMemberRef, JvmError> {
        let Constant::Raw { tag, bytes } = self.pool.entry(index, offset)? else {
            return Err(malformed(
                offset,
                "expected a member constant pool reference",
            ));
        };
        if !tags.contains(&tag) {
            return Err(malformed(offset, "invalid member constant pool tag"));
        }
        let mut reference = Reader::new(bytes, offset);
        let owner = self.class(reference.u16()?, offset)?;
        let (name, descriptor) = self.name_and_type(reference.u16()?, offset)?;
        Ok(JvmMemberRef {
            owner,
            name,
            descriptor,
            interface: tag == 11,
        })
    }

    fn name_and_type(&self, index: u16, offset: usize) -> Result<(JvmName, JvmName), JvmError> {
        let Constant::Raw { tag: 12, bytes } = self.pool.entry(index, offset)? else {
            return Err(malformed(
                offset,
                "expected a NameAndType constant pool reference",
            ));
        };
        let mut pair = Reader::new(bytes, offset);
        Ok((
            self.pool.name(pair.u16()?, offset)?,
            self.pool.name(pair.u16()?, offset)?,
        ))
    }
}

fn read_value_kind(reader: &mut Reader<'_>) -> Result<JvmValueKind, JvmError> {
    let start = reader.offset();
    let mut dimensions = 0;
    let mut byte = reader.u8()?;
    while byte == b'[' {
        dimensions += 1;
        if dimensions > 255 {
            return Err(malformed(start, "descriptor exceeds 255 array dimensions"));
        }
        byte = reader.u8()?;
    }
    let kind = match byte {
        b'B' | b'C' | b'I' | b'S' | b'Z' => JvmValueKind::Int,
        b'J' => JvmValueKind::Long,
        b'F' => JvmValueKind::Float,
        b'D' => JvmValueKind::Double,
        b'L' => {
            let mut component_empty = true;
            loop {
                match modified_utf8_unit(reader)? {
                    0x3b if !component_empty => break,
                    0x2f if !component_empty => component_empty = true,
                    0x3b | 0x2f | 0x2e | 0x5b => {
                        return Err(malformed(start, "invalid object type in descriptor"));
                    }
                    _ => component_empty = false,
                }
            }
            JvmValueKind::Reference
        }
        _ => return Err(malformed(start, "invalid value type in descriptor")),
    };
    Ok(if dimensions == 0 {
        kind
    } else {
        JvmValueKind::Reference
    })
}

fn finish_descriptor(reader: &Reader<'_>) -> Result<(), JvmError> {
    if reader.has_data() {
        return Err(malformed(reader.offset(), "trailing bytes in descriptor"));
    }
    Ok(())
}

fn read_signature(bytes: &[u8], origin: usize) -> Result<JvmSignature, JvmError> {
    let mut reader = Reader::new(bytes, origin);
    if reader.u8()? != b'(' {
        return Err(malformed(origin, "invalid method descriptor"));
    }
    let mut parameters = Vec::new();
    let mut slots = 0;
    while reader.bytes.get(reader.cursor) != Some(&b')') {
        let kind = read_value_kind(&mut reader)?;
        slots += kind.slots();
        if slots > 255 {
            return Err(malformed(
                origin,
                "method descriptor exceeds 255 parameter slots",
            ));
        }
        parameters.push(kind);
    }
    reader.u8()?;
    let result = if reader.bytes.get(reader.cursor) == Some(&b'V') {
        reader.u8()?;
        None
    } else {
        Some(read_value_kind(&mut reader)?)
    };
    finish_descriptor(&reader)?;
    Ok(JvmSignature { parameters, result })
}

fn modified_utf8_unit(reader: &mut Reader<'_>) -> Result<u16, JvmError> {
    let offset = reader.offset();
    let first = reader.u8()?;
    let unit = match first {
        1..=0x7f => u16::from(first),
        0xc0 => {
            if reader.u8()? != 0x80 {
                return Err(malformed(offset, "invalid modified UTF-8 null"));
            }
            0
        }
        0xc2..=0xdf => (u16::from(first & 0x1f) << 6) | continuation(reader)?,
        0xe0..=0xef => {
            let unit = (u16::from(first & 0x0f) << 12)
                | (continuation(reader)? << 6)
                | continuation(reader)?;
            if unit < 0x800 {
                return Err(malformed(offset, "overlong modified UTF-8 sequence"));
            }
            unit
        }
        _ => return Err(malformed(offset, "invalid modified UTF-8 byte")),
    };
    Ok(unit)
}

fn continuation(reader: &mut Reader<'_>) -> Result<u16, JvmError> {
    let offset = reader.offset();
    let byte = reader.u8()?;
    if byte & 0xc0 != 0x80 {
        return Err(malformed(
            offset,
            "invalid modified UTF-8 continuation byte",
        ));
    }
    Ok(u16::from(byte & 0x3f))
}

fn skip_attributes(reader: &mut Reader<'_>, pool: &Pool<'_>) -> Result<(), JvmError> {
    for _ in 0..reader.u16()? {
        let offset = reader.offset();
        pool.utf8(reader.u16()?, offset)?;
        let length = reader.u32()? as usize;
        reader.take(length)?;
    }
    Ok(())
}

#[derive(Default)]
struct CodeDetails {
    exception_table: std::ops::Range<usize>,
    error: Option<JvmError>,
}

fn read_method(
    reader: &mut Reader<'_>,
    pool: &Pool<'_>,
    index: usize,
    selected: bool,
    mut details: Option<&mut CodeDetails>,
) -> Result<Option<JvmMethod>, JvmError> {
    let file_offset = reader.offset();
    let access_flags = reader.u16()?;
    let name_index = reader.u16()?;
    let descriptor_index = reader.u16()?;
    if !selected {
        skip_attributes(reader, pool)?;
        return Ok(None);
    }
    let name = pool.name(name_index, file_offset + 2)?;
    let descriptor = pool.name(descriptor_index, file_offset + 4)?;
    let mut code = None;
    for _ in 0..reader.u16()? {
        let offset = reader.offset();
        let (_, attribute_name) = pool.utf8(reader.u16()?, offset)?;
        let length = reader.u32()? as usize;
        let info_offset = reader.offset();
        let info = reader.take(length)?;
        if attribute_name == b"Code" {
            if code.is_some() {
                return Err(malformed(offset, "duplicate Code attribute"));
            }
            code = Some(read_code(
                Reader::new(info, info_offset),
                pool,
                details.as_deref_mut(),
            )?);
        }
    }
    Ok(Some(JvmMethod {
        index,
        file_offset,
        name,
        descriptor,
        access_flags,
        code,
    }))
}

fn read_code(
    mut reader: Reader<'_>,
    pool: &Pool<'_>,
    mut details: Option<&mut CodeDetails>,
) -> Result<JvmCode, JvmError> {
    let max_stack = reader.u16()?;
    let max_locals = reader.u16()?;
    let byte_length = reader.u32()? as usize;
    let file_offset = reader.offset();
    if !(1..=65_535).contains(&byte_length) {
        return Err(malformed(file_offset - 4, "invalid code_length"));
    }
    reader.take(byte_length)?;
    let mut exception_table_count = 0;
    let exception_table_offset = reader.offset() + 2;
    let tail = (|| {
        exception_table_count = reader.u16()?;
        let table_size = usize::from(exception_table_count) * 8;
        if let Some(details) = details.as_deref_mut() {
            let available = reader.bytes.len() - reader.cursor;
            details.exception_table =
                exception_table_offset..exception_table_offset + table_size.min(available);
        }
        reader.take(table_size)?;
        skip_attributes(&mut reader, pool)?;
        if reader.has_data() {
            return Err(malformed(
                reader.offset(),
                "trailing bytes in Code attribute",
            ));
        }
        Ok(())
    })();
    if let Err(issue) = tail {
        match details {
            Some(details) => details.error = Some(issue),
            None => return Err(issue),
        }
    }
    Ok(JvmCode {
        file_offset,
        byte_length,
        max_stack,
        max_locals,
        exception_table_offset,
        exception_table_count,
    })
}

pub fn inspect_jvm(bytes: &[u8], offset: usize, limit: usize) -> Result<JvmClass, JvmError> {
    read_class(bytes, offset, limit, None).map(|(class, _)| class)
}

fn read_class_prefix(bytes: &[u8]) -> Result<(Reader<'_>, Pool<'_>, JvmClass), JvmError> {
    let mut reader = Reader::new(bytes, 0);
    if reader.u32()? != 0xcafe_babe {
        return Err(malformed(0, "incorrect class magic"));
    }
    let minor_version = reader.u16()?;
    let major_version = reader.u16()?;
    if !(45..=70).contains(&major_version) {
        return Err(JvmError::Unsupported(format!(
            "class file version {major_version}.{minor_version}"
        )));
    }
    if major_version >= 56 && !matches!(minor_version, 0 | 65535) {
        return Err(malformed(4, "invalid minor version"));
    }
    let constant_pool_count = reader.u16()?;
    let mut pool = Pool::parse(&mut reader, constant_pool_count)?;
    pool.major_version = major_version;
    let constant_pool_end = reader.offset();
    let access_flags = reader.u16()?;
    let class_index = reader.u16()?;
    let super_index = reader.u16()?;
    let class_name = pool.class_name(class_index, constant_pool_end + 2)?;
    let super_name = (super_index != 0)
        .then(|| pool.class_name(super_index, constant_pool_end + 4))
        .transpose()?;
    let interface_count = reader.u16()?;
    reader.take(usize::from(interface_count) * 2)?;
    let field_count = reader.u16()?;
    for _ in 0..field_count {
        reader.take(6)?;
        skip_attributes(&mut reader, &pool)?;
    }
    let method_count = usize::from(reader.u16()?);
    let constant_pool_tags = std::mem::take(&mut pool.counts);
    Ok((
        reader,
        pool,
        JvmClass {
            major_version,
            minor_version,
            constant_pool_count,
            constant_pool_end,
            constant_pool_tags,
            access_flags,
            class_name,
            super_name,
            interface_count,
            field_count,
            method_count,
            methods: Vec::new(),
            next_offset: None,
            scope: "Partial static inventory. Name text is a bounded preview. Constant pool cross-references, exception entries, unrequested methods, and attribute contents outside requested Code headers remain unverified.",
        },
    ))
}

fn read_class<'a>(
    bytes: &'a [u8],
    offset: usize,
    limit: usize,
    mut details: Option<&mut CodeDetails>,
) -> Result<(JvmClass, Pool<'a>), JvmError> {
    let (mut reader, mut pool, mut class) = read_class_prefix(bytes)?;
    let method_count = class.method_count;
    if offset > method_count {
        return Err(JvmError::Malformed(format!(
            "method offset {offset} exceeds method count {method_count}"
        )));
    }
    let end = (offset + limit.clamp(1, MAX_METHODS)).min(method_count);
    let mut methods = Vec::with_capacity(end - offset);
    for index in 0..method_count {
        if let Some(method) = read_method(
            &mut reader,
            &pool,
            index,
            (offset..end).contains(&index),
            details.as_deref_mut(),
        )? {
            methods.push(method);
        }
    }
    read_class_tail(&mut reader, &mut pool)?;
    class.methods = methods;
    class.next_offset = (end < method_count).then_some(end);
    Ok((class, pool))
}

fn read_class_tail<'a>(reader: &mut Reader<'a>, pool: &mut Pool<'a>) -> Result<(), JvmError> {
    for _ in 0..reader.u16()? {
        let offset = reader.offset();
        let (_, name) = pool.utf8(reader.u16()?, offset)?;
        let length = reader.u32()? as usize;
        let origin = reader.offset();
        let info = reader.take(length)?;
        if name == b"BootstrapMethods" {
            if pool.bootstrap_attribute.is_none() {
                pool.bootstrap_attribute = Some((origin, info));
            } else {
                pool.duplicate_bootstrap_attribute.get_or_insert(offset);
            }
        }
    }
    if reader.has_data() {
        return Err(malformed(
            reader.offset(),
            "trailing bytes after class file",
        ));
    }
    Ok(())
}

pub(crate) struct IndexedClass<'a> {
    bytes: &'a [u8],
    pool: Arc<Pool<'a>>,
    method_offsets: Vec<usize>,
}

impl<'a> IndexedClass<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self, JvmError> {
        let (mut reader, mut pool, class) = read_class_prefix(bytes)?;
        let mut method_offsets =
            Vec::with_capacity(class.method_count.min((bytes.len() - reader.offset()) / 8));
        for index in 0..class.method_count {
            method_offsets.push(reader.offset());
            read_method(&mut reader, &pool, index, false, None)?;
        }
        read_class_tail(&mut reader, &mut pool)?;
        Ok(Self {
            bytes,
            pool: Arc::new(pool),
            method_offsets,
        })
    }

    pub(crate) fn method_count(&self) -> usize {
        self.method_offsets.len()
    }

    pub(crate) fn pseudocode_input(
        &self,
        method_index: usize,
        max_rows: usize,
    ) -> Result<JvmPseudocodeInput<'a>, JvmError> {
        let method_count = self.method_count();
        if method_index > method_count {
            return Err(JvmError::Malformed(format!(
                "method offset {method_index} exceeds method count {method_count}"
            )));
        }
        let &offset = self.method_offsets.get(method_index).ok_or_else(|| {
            JvmError::Malformed(format!("method index {method_index} is out of range"))
        })?;
        let mut reader = Reader::new(&self.bytes[offset..], offset);
        let mut details = CodeDetails::default();
        let method = read_method(
            &mut reader,
            &self.pool,
            method_index,
            true,
            Some(&mut details),
        )?
        .expect("selected method is returned");
        decode_pseudocode_input(
            self.bytes,
            method,
            Arc::clone(&self.pool),
            details,
            max_rows,
        )
    }
}

pub(crate) fn pseudocode_input(
    bytes: &[u8],
    method_index: usize,
    max_rows: usize,
) -> Result<JvmPseudocodeInput<'_>, JvmError> {
    let mut details = CodeDetails::default();
    let (mut class, pool) = read_class(bytes, method_index, 1, Some(&mut details))?;
    let method = class.methods.pop().ok_or_else(|| {
        JvmError::Malformed(format!("method index {method_index} is out of range"))
    })?;
    decode_pseudocode_input(bytes, method, Arc::new(pool), details, max_rows)
}

fn decode_pseudocode_input<'a>(
    bytes: &'a [u8],
    method: JvmMethod,
    pool: Arc<Pool<'a>>,
    details: CodeDetails,
    max_rows: usize,
) -> Result<JvmPseudocodeInput<'a>, JvmError> {
    let mut error = details.error;
    let (origin, descriptor) = pool.utf8(
        method.descriptor.constant_pool_index,
        method.file_offset + 4,
    )?;
    let signature = read_signature(descriptor, origin)?;
    let refs = JvmReferences { pool };
    let mut instructions = Vec::new();
    let mut decoded_bytes = 0;
    let mut exceptions = Vec::new();
    let mut exceptions_limited = false;
    if let Some(code) = &method.code {
        let raw = &bytes[code.file_offset..code.file_offset + code.byte_length];
        let mut reader = Reader::new(raw, code.file_offset);
        while reader.has_data() && instructions.len() < max_rows {
            match decode_instruction(&mut reader, MAX_SEMANTIC_SWITCH_CASES) {
                Ok(instruction) => {
                    decoded_bytes = reader.cursor;
                    instructions.push(instruction);
                }
                Err(issue) => {
                    error.get_or_insert(issue);
                    break;
                }
            }
        }
        let exception_count = usize::from(code.exception_table_count);
        exceptions_limited = exception_count > MAX_EXCEPTION_ENTRIES;
        let table = &bytes[details.exception_table];
        let mut reader = Reader::new(table, code.exception_table_offset);
        for _ in 0..exception_count.min(MAX_EXCEPTION_ENTRIES) {
            match read_exception(&mut reader, &refs) {
                Ok(entry) => exceptions.push(entry),
                Err(issue) => {
                    error.get_or_insert(issue);
                    break;
                }
            }
        }
    }
    Ok(JvmPseudocodeInput {
        method,
        instructions,
        decoded_bytes,
        error,
        refs,
        signature,
        exceptions,
        exceptions_limited,
    })
}

fn read_exception(
    reader: &mut Reader<'_>,
    refs: &JvmReferences<'_>,
) -> Result<JvmExceptionEntry, JvmError> {
    let file_offset = reader.offset();
    let start_offset = usize::from(reader.u16()?);
    let end_offset = usize::from(reader.u16()?);
    let handler_offset = usize::from(reader.u16()?);
    let catch_type_index = reader.u16()?;
    let catch_type = (catch_type_index != 0)
        .then(|| refs.class(catch_type_index, file_offset + 6))
        .transpose()?;
    Ok(JvmExceptionEntry {
        file_offset,
        start_offset,
        end_offset,
        handler_offset,
        catch_type_index,
        catch_type,
    })
}

pub fn method_jvm(
    bytes: &[u8],
    method_index: usize,
    offset: usize,
    limit: usize,
) -> Result<JvmInstructionPage, JvmError> {
    let method = inspect_jvm(bytes, method_index, 1)?
        .methods
        .pop()
        .ok_or_else(|| {
            JvmError::Malformed(format!("method index {method_index} is out of range"))
        })?;
    let Some(code) = &method.code else {
        if offset != 0 {
            return Err(JvmError::Malformed(format!(
                "instruction offset {offset} exceeds the empty method body"
            )));
        }
        return Ok(JvmInstructionPage {
            method: Some(method),
            instructions: Vec::new(),
            next_offset: None,
            error: None,
            scope: "The method declares no Code attribute.",
        });
    };
    let mut page = decode_jvm(bytes, code, offset, limit)?;
    page.method = Some(method);
    Ok(page)
}

/// Decode up to `limit` instructions from the byte `offset` of a Code
/// attribute.
///
/// Cost: the instructions before `offset` are decoded again on every call,
/// since only a walk from the start shows that `offset` is an instruction
/// boundary (switch padding depends on the position). One call decodes at
/// most the 65,535-byte Code attribute; the prefix is decoded without
/// keeping its instructions or previewing switch cases.
pub fn decode_jvm(
    bytes: &[u8],
    code: &JvmCode,
    offset: usize,
    limit: usize,
) -> Result<JvmInstructionPage, JvmError> {
    if !(1..=65_535).contains(&code.byte_length) || offset > code.byte_length {
        return Err(malformed(
            code.file_offset,
            "invalid Code span or instruction offset",
        ));
    }
    let end = code
        .file_offset
        .checked_add(code.byte_length)
        .ok_or_else(|| malformed(code.file_offset, "invalid Code span"))?;
    let raw = bytes
        .get(code.file_offset..end)
        .ok_or_else(|| malformed(code.file_offset, "truncated Code span"))?;
    let mut reader = Reader::new(raw, code.file_offset);
    while reader.cursor < offset {
        decode_instruction(&mut reader, 0)?;
    }
    if reader.cursor != offset {
        return Err(malformed(
            code.file_offset + offset,
            "offset is inside an instruction",
        ));
    }

    let limit = limit.clamp(1, MAX_INSTRUCTIONS);
    let mut instructions = Vec::with_capacity(limit.min(raw.len() - offset));
    let mut error = None;
    while reader.has_data() && instructions.len() < limit {
        match decode_instruction(&mut reader, MAX_SWITCH_CASES) {
            Ok(instruction) => instructions.push(instruction),
            Err(issue) => {
                error = Some(issue);
                break;
            }
        }
    }
    let next_offset = (error.is_none() && reader.has_data()).then_some(reader.cursor);
    Ok(JvmInstructionPage {
        method: None,
        instructions,
        next_offset,
        error,
        scope: "Partial static instruction decode. Operand values are encoded references or computed byte targets. Target boundaries, constant pool operand types, local slots and stack behavior remain unverified. Switch cases are bounded previews.",
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn class_with_method(
        descriptor: &[u8],
        code: &[u8],
        exception_data: &[u8],
    ) -> Vec<u8> {
        let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52, 0, 6];
        bytes.extend([1, 0, 1, b'C', 7, 0, 1, 1, 0, 1, b'm', 1]);
        bytes.extend((descriptor.len() as u16).to_be_bytes());
        bytes.extend(descriptor);
        bytes.extend([1, 0, 4, b'C', b'o', b'd', b'e']);
        bytes.extend([0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1]);
        bytes.extend([0, 9, 0, 3, 0, 4, 0, 1, 0, 5]);
        bytes.extend(((8 + code.len() + exception_data.len()) as u32).to_be_bytes());
        bytes.extend([0, 1, 0, 1]);
        bytes.extend((code.len() as u32).to_be_bytes());
        bytes.extend(code);
        bytes.extend(exception_data);
        bytes.extend([0, 0]);
        bytes
    }

    #[test]
    fn indexed_methods_match_standalone_inputs_across_local_failures() {
        let catches = [0, 1, 0, 0, 0, 1, 0, 1, 0, 2, 0, 0];
        let mut bytes = class_with_method(b"()V", &[0, 0xb1, 0xff], &catches);
        let method_start = read_class_prefix(&bytes).unwrap().0.offset();
        let method_end = bytes.len() - 2;
        let mut invalid_code = bytes[method_start..method_end].to_vec();
        invalid_code[18..22].fill(0);
        let partial = class_with_method(b"()V", &[0, 0xb1], &[0, 2, 0, 0, 0, 1, 0, 1, 0, 0, 0]);
        bytes.truncate(method_end);
        bytes[method_start - 2..method_start].copy_from_slice(&3_u16.to_be_bytes());
        bytes.extend(invalid_code);
        bytes.extend(&partial[method_start..]);

        let indexed = IndexedClass::parse(&bytes).unwrap();
        assert_eq!(indexed.method_count(), 3);
        for method_index in [0, 2] {
            for max_rows in [0, 1, 10] {
                let indexed = indexed.pseudocode_input(method_index, max_rows).unwrap();
                let standalone = pseudocode_input(&bytes, method_index, max_rows).unwrap();
                let observed = |input: &JvmPseudocodeInput<'_>| {
                    serde_json::to_value((
                        &input.method,
                        &input.instructions,
                        input.decoded_bytes,
                        &input.error,
                        &input.exceptions,
                        input.exceptions_limited,
                    ))
                    .unwrap()
                };
                assert_eq!(observed(&indexed), observed(&standalone));
                assert_eq!(
                    indexed.signature.parameters,
                    standalone.signature.parameters
                );
                assert_eq!(indexed.signature.result, standalone.signature.result);
                assert_eq!(indexed.refs.class(2, 0).unwrap().value, "C");
            }
        }
        for method_index in [1, 3, 4] {
            assert_eq!(
                indexed
                    .pseudocode_input(method_index, 10)
                    .err()
                    .unwrap()
                    .to_string(),
                pseudocode_input(&bytes, method_index, 10)
                    .err()
                    .unwrap()
                    .to_string(),
            );
        }
    }

    #[test]
    fn semantic_input_keeps_decoded_prefix_and_parses_exception_references() {
        let exceptions = [0, 1, 0, 0, 0, 1, 0, 1, 0, 2, 0, 0];
        let bytes = class_with_method(b"(J[[DDLpackage/C;)V", &[0, 0xb1, 0xff], &exceptions);
        let input = pseudocode_input(&bytes, 0, 10).unwrap();
        assert_eq!(input.decoded_bytes, 2);
        assert_eq!(input.instructions.len(), 2);
        assert!(matches!(input.error, Some(JvmError::Malformed(_))));
        let catch = &input.exceptions[0];
        assert_eq!(catch.catch_type.as_ref().unwrap().value, "C");
        assert_eq!(
            (catch.start_offset, catch.end_offset, catch.handler_offset),
            (0, 1, 1)
        );
        assert_eq!(
            input.signature.parameters,
            [
                JvmValueKind::Long,
                JvmValueKind::Reference,
                JvmValueKind::Double,
                JvmValueKind::Reference
            ]
        );
        assert_eq!(input.signature.result, None);
        assert!(!input.exceptions_limited);
    }

    #[test]
    fn semantic_input_preserves_code_when_exception_table_is_truncated() {
        let exceptions = [0, 2, 0, 0, 0, 1, 0, 1, 0, 0, 0];
        let bytes = class_with_method(b"()V", &[0, 0xb1], &exceptions);
        assert!(inspect_jvm(&bytes, 0, 1).is_err());
        let input = pseudocode_input(&bytes, 0, 1).unwrap();
        assert_eq!(input.decoded_bytes, 1);
        assert!(matches!(input.error, Some(JvmError::Malformed(_))));
        assert_eq!(input.exceptions.len(), 1);
        assert!(input.exceptions[0].catch_type.is_none());
    }

    #[test]
    fn semantic_input_reports_limited_exception_entries_and_invalid_catch_types() {
        let mut table = vec![0, 65];
        for _ in 0..65 {
            table.extend([0, 0, 0, 1, 0, 1, 0, 0]);
        }
        table.extend([0, 0]);
        let bytes = class_with_method(b"()V", &[0, 0xb1], &table);
        let input = pseudocode_input(&bytes, 0, 10).unwrap();
        assert_eq!(input.exceptions.len(), 64);
        assert!(input.exceptions_limited);
        assert!(input.error.is_none());

        table[17] = 1;
        let bytes = class_with_method(b"()V", &[0, 0xb1], &table);
        let input = pseudocode_input(&bytes, 0, 10).unwrap();
        assert_eq!(input.decoded_bytes, 2);
        assert_eq!(input.exceptions.len(), 1);
        assert!(matches!(input.error, Some(JvmError::Malformed(_))));
    }

    #[test]
    fn semantic_references_check_pool_tags_and_preserve_constant_bits() {
        let mut data = vec![1, 0, 1, b'C', 7, 0, 1, 1, 0, 1, b'x', 1, 0, 1, b'J'];
        data.extend([12, 0, 3, 0, 4, 9, 0, 2, 0, 5]);
        data.extend([
            1, 0, 4, b'(', b'F', b')', b'D', 12, 0, 3, 0, 7, 11, 0, 2, 0, 8,
        ]);
        data.extend([4, 0x80, 0, 0, 0, 8, 0, 1, 17, 0, 0, 0, 5]);
        let pool = Pool::parse(&mut Reader::new(&data, 20), 13).unwrap();
        let refs = JvmReferences {
            pool: Arc::new(pool),
        };
        let (field, kind) = refs.field(6, 123).unwrap();
        assert_eq!(field.owner.value, "C");
        assert_eq!(field.name.value, "x");
        assert_eq!(kind, JvmValueKind::Long);
        let (method, signature) = refs.method(9, 123).unwrap();
        assert!(method.interface);
        assert_eq!(signature.parameters, [JvmValueKind::Float]);
        assert_eq!(signature.result, Some(JvmValueKind::Double));
        assert!(refs.field(9, 123).is_err());
        assert!(refs.method(6, 123).is_err());
        assert!(matches!(
            refs.constant(10, 123),
            Ok(JvmConstantValue::FloatBits(0x8000_0000))
        ));
        assert!(
            matches!(refs.constant(11, 123), Ok(JvmConstantValue::String(name)) if name.value == "C")
        );
        assert!(matches!(
            refs.constant(12, 123),
            Err(JvmError::Unsupported(_))
        ));
    }

    fn class_with_bootstrap(attributes: &[&[u8]], reference_kind: u8) -> Vec<u8> {
        let mut bytes = class_with_method(b"()V", &[0xb1], &[0; 4]);
        let pool_end = read_class_prefix(&bytes).unwrap().2.constant_pool_end;
        bytes[7] = 55;
        bytes[9] = 18;
        let mut pool = vec![1, 0, 16]; // #6
        pool.extend(b"BootstrapMethods");
        pool.extend([12, 0, 3, 0, 4]); // #7 NameAndType m:()V
        pool.extend([10, 0, 2, 0, 7]); // #8 Methodref C.m:()V
        pool.extend([15, reference_kind, 0, 8]); // #9 MethodHandle
        pool.extend([18, 0, 0, 0, 7]); // #10 InvokeDynamic bootstrap #0
        pool.extend([1, 0, 1, b'J']); // #11 descriptor
        pool.extend([12, 0, 3, 0, 11]); // #12 NameAndType m:J
        pool.extend([17, 0, 0, 0, 12]); // #13 Dynamic bootstrap #0
        pool.extend([16, 0, 4]); // #14 MethodType ()V
        pool.extend([4, 0x80, 0, 0, 0]); // #15 Float negative zero
        pool.extend([11, 0, 2, 0, 7]); // #16 InterfaceMethodref C.m:()V
        pool.extend([15, 6, 0, 16]); // #17 static interface MethodHandle
        bytes.splice(pool_end..pool_end, pool);
        bytes.truncate(bytes.len() - 2);
        bytes.extend((attributes.len() as u16).to_be_bytes());
        for attribute in attributes {
            bytes.extend([0, 6]);
            bytes.extend((attribute.len() as u32).to_be_bytes());
            bytes.extend(*attribute);
        }
        bytes
    }

    #[test]
    fn bootstrap_metadata_preserves_indices_and_argument_order() {
        let attribute = [0, 1, 0, 9, 0, 4, 0, 14, 0, 15, 0, 17, 0, 13];
        let bytes = class_with_bootstrap(&[&attribute], 6);
        let indexed = IndexedClass::parse(&bytes).unwrap();
        for input in [
            pseudocode_input(&bytes, 0, 8).unwrap(),
            indexed.pseudocode_input(0, 8).unwrap(),
        ] {
            let call = input.refs.dynamic_site(10, 123).unwrap();
            assert!(!call.is_constant);
            assert_eq!(call.name.value, "m");
            assert_eq!(call.descriptor.value, "()V");
            assert!(call.signature.parameters.is_empty());
            assert_eq!(call.signature.result, None);
            assert_eq!(call.bootstrap_index, 0);
            assert_eq!(
                call.bootstrap_file_offset,
                bytes.len() - attribute.len() + 2
            );
            assert_eq!(call.bootstrap.index, 9);
            assert_eq!(call.bootstrap.reference_kind, 6);
            assert_eq!(call.bootstrap.target_index, 8);
            assert_eq!(call.bootstrap.owner.value, "C");
            assert_eq!(call.bootstrap.name.value, "m");
            assert_eq!(call.bootstrap.descriptor.value, "()V");
            assert!(call.bootstrap.signature.unwrap().parameters.is_empty());
            assert!(matches!(
                call.arguments.as_slice(),
                [
                    JvmBootstrapArgument::MethodType { index: 14, descriptor, signature },
                    JvmBootstrapArgument::Constant { index: 15, value: JvmConstantValue::FloatBits(0x8000_0000) },
                    JvmBootstrapArgument::Handle(JvmHandle { index: 17, target_index: 16, .. }),
                    JvmBootstrapArgument::Dynamic { index: 13 }
                ] if descriptor.value == "()V" && signature.result.is_none()
            ));

            let constant = input.refs.dynamic_site(13, 123).unwrap();
            assert!(constant.is_constant);
            assert!(input.refs.is_dynamic_constant(13));
            assert!(!input.refs.is_dynamic_constant(10));
            assert!(constant.signature.parameters.is_empty());
            assert_eq!(constant.signature.result, Some(JvmValueKind::Long));
        }
    }

    #[test]
    fn bootstrap_validation_is_deferred_and_bounds_arguments() {
        let valid = [0, 1, 0, 9, 0, 0];
        let truncated = [0, 1, 0, 9, 0, 1];
        let invalid_argument = [0, 1, 0, 9, 0, 1, 0, 10];
        for (attributes, kind) in [
            (vec![], 6),
            (vec![valid.as_slice(), valid.as_slice()], 6),
            (vec![truncated.as_slice()], 6),
            (vec![invalid_argument.as_slice()], 6),
            (vec![valid.as_slice()], 1),
        ] {
            let bytes = class_with_bootstrap(&attributes, kind);
            assert!(inspect_jvm(&bytes, 0, 1).is_ok());
            let input = pseudocode_input(&bytes, 0, 8).unwrap();
            assert!(input.error.is_none());
            assert!(matches!(
                input.refs.dynamic_site(10, 123),
                Err(JvmError::Malformed(_))
            ));
        }

        let mut oversized = vec![0, 1, 0, 9, 0, 65];
        for _ in 0..65 {
            oversized.extend([0, 15]);
        }
        let bytes = class_with_bootstrap(&[&oversized], 6);
        let input = pseudocode_input(&bytes, 0, 8).unwrap();
        assert!(matches!(
            input.refs.dynamic_site(10, 123),
            Err(JvmError::Unsupported(_))
        ));
    }

    #[test]
    fn semantic_switches_keep_more_cases_than_structural_previews() {
        let mut code = vec![0xaa, 0, 0, 0];
        code.extend(i32::to_be_bytes(0));
        code.extend(i32::to_be_bytes(-1));
        code.extend(i32::to_be_bytes(98));
        code.extend([0; 400]);
        let bytes = class_with_method(b"()V", &code, &[0; 4]);
        let structural = method_jvm(&bytes, 0, 0, 1).unwrap();
        let input = pseudocode_input(&bytes, 0, 1).unwrap();
        for (instruction, preview) in [
            (&structural.instructions[0], 16),
            (&input.instructions[0], 96),
        ] {
            let Some(JvmOperand::Switch {
                cases, case_count, ..
            }) = &instruction.operand
            else {
                panic!("expected switch operand");
            };
            assert_eq!((*case_count, cases.len()), (100, preview));
            assert_eq!(cases[0].key, -1);
        }
        assert_eq!(input.decoded_bytes, code.len());
    }

    #[test]
    fn semantic_input_reads_descriptors_past_the_preview_and_checks_slot_bounds() {
        let mut descriptor = b"(L".to_vec();
        descriptor.extend([b'a'; 300]);
        descriptor.extend(b";J)F");
        let bytes = class_with_method(&descriptor, &[0xb1], &[0; 4]);
        let input = pseudocode_input(&bytes, 0, 1).unwrap();
        assert!(input.method.descriptor.truncated);
        assert_eq!(
            input.signature.parameters,
            [JvmValueKind::Reference, JvmValueKind::Long]
        );
        assert_eq!(input.signature.result, Some(JvmValueKind::Float));

        let mut too_many_slots = vec![b'('];
        too_many_slots.extend([b'J'; 128]);
        too_many_slots.extend(b")V");
        assert!(read_signature(&too_many_slots, 0).is_err());
        descriptor[280] = 0xff;
        assert!(read_signature(&descriptor, 0).is_err());
    }

    #[test]
    fn paginates_wide_instruction_boundaries_and_preserves_a_valid_prefix() {
        let bytes = [
            0xde, 0xad, 0x00, 0xc4, 0x84, 0x01, 0x18, 0xfc, 0x18, 0xb1, 0xff,
        ];
        let code = JvmCode {
            file_offset: 2,
            byte_length: 9,
            max_stack: 0,
            max_locals: 281,
            exception_table_offset: bytes.len(),
            exception_table_count: 0,
        };
        let first = decode_jvm(&bytes, &code, 0, 2).unwrap();
        let wide = &first.instructions[1];
        assert_eq!((wide.offset, wide.file_offset, wide.byte_length), (1, 3, 6));
        assert_eq!(wide.mnemonic, "wide");
        assert_eq!(first.next_offset, Some(7));
        assert!(decode_jvm(&bytes, &code, 2, 2).is_err());
        let last = decode_jvm(&bytes, &code, 7, 2).unwrap();
        assert_eq!(last.instructions[0].mnemonic, "return");
        assert!(matches!(last.error, Some(JvmError::Malformed(_))));
        assert_eq!(last.next_offset, None);
    }
}

fn decode_instruction(
    reader: &mut Reader<'_>,
    switch_limit: usize,
) -> Result<JvmInstruction, JvmError> {
    let offset = reader.cursor;
    let file_offset = reader.offset();
    let opcode = reader.u8()?;
    let mnemonic = *OPCODES
        .get(usize::from(opcode))
        .ok_or_else(|| malformed(file_offset, "reserved or invalid opcode"))?;
    let operand = match opcode {
        0x10 => Some(JvmOperand::Immediate {
            value: i16::from(reader.u8()? as i8),
        }),
        0x11 => Some(JvmOperand::Immediate {
            value: reader.u16()? as i16,
        }),
        0x12 => Some(JvmOperand::ConstantPool {
            index: u16::from(reader.u8()?),
            extra: None,
        }),
        0x13 | 0x14 | 0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 => Some(JvmOperand::ConstantPool {
            index: reader.u16()?,
            extra: None,
        }),
        0xb9 | 0xba | 0xc5 => {
            let index = reader.u16()?;
            let extra = match opcode {
                0xb9 => {
                    let count = reader.u8()?;
                    if count == 0 || reader.u8()? != 0 {
                        return Err(malformed(file_offset, "invalid invokeinterface operand"));
                    }
                    Some(count)
                }
                0xba => {
                    if reader.u16()? != 0 {
                        return Err(malformed(
                            file_offset,
                            "nonzero invokedynamic reserved bytes",
                        ));
                    }
                    None
                }
                _ => {
                    let dimensions = reader.u8()?;
                    if dimensions == 0 {
                        return Err(malformed(file_offset, "zero multianewarray dimensions"));
                    }
                    Some(dimensions)
                }
            };
            Some(JvmOperand::ConstantPool { index, extra })
        }
        0xbc => {
            let value = i16::from(reader.u8()?);
            if !(4..=11).contains(&value) {
                return Err(malformed(file_offset, "invalid newarray type"));
            }
            Some(JvmOperand::Immediate { value })
        }
        0x15..=0x19 | 0x36..=0x3a | 0x84 | 0xa9 => {
            let index = u16::from(reader.u8()?);
            let increment = (opcode == 0x84)
                .then(|| reader.u8().map(|value| i16::from(value as i8)))
                .transpose()?;
            Some(JvmOperand::Local {
                index,
                increment,
                wide_mnemonic: None,
            })
        }
        0x99..=0xa8 | 0xc6..=0xc9 => {
            let displacement = if opcode >= 0xc8 {
                reader.u32()? as i32
            } else {
                i32::from(reader.u16()? as i16)
            };
            Some(JvmOperand::Branch {
                displacement,
                target_offset: offset as i64 + i64::from(displacement),
            })
        }
        0xaa | 0xab => Some(decode_switch(reader, offset, opcode == 0xaa, switch_limit)?),
        0xc4 => {
            let modified = reader.u8()?;
            if !matches!(modified, 0x15..=0x19 | 0x36..=0x3a | 0x84 | 0xa9) {
                return Err(malformed(file_offset, "invalid wide opcode"));
            }
            let index = reader.u16()?;
            let increment = (modified == 0x84)
                .then(|| reader.u16().map(|value| value as i16))
                .transpose()?;
            Some(JvmOperand::Local {
                index,
                increment,
                wide_mnemonic: Some(OPCODES[usize::from(modified)]),
            })
        }
        _ => None,
    };
    Ok(JvmInstruction {
        offset,
        file_offset,
        byte_length: reader.cursor - offset,
        opcode,
        mnemonic,
        operand,
    })
}

fn decode_switch(
    reader: &mut Reader<'_>,
    offset: usize,
    table: bool,
    limit: usize,
) -> Result<JvmOperand, JvmError> {
    let file_offset = reader.origin + offset;
    let padding = (4 - reader.cursor % 4) % 4;
    if reader.take(padding)?.iter().any(|byte| *byte != 0) {
        return Err(malformed(file_offset, "nonzero switch padding"));
    }
    let default_target_offset = offset as i64 + i64::from(reader.u32()? as i32);
    let first = reader.u32()? as i32;
    let (case_count, size) = if table {
        let high = reader.u32()? as i32;
        if high < first {
            return Err(malformed(
                file_offset,
                "tableswitch high key precedes low key",
            ));
        }
        (i64::from(high) - i64::from(first) + 1, 4)
    } else {
        (i64::from(first), 8)
    };
    if case_count < 0 || case_count * size > (reader.bytes.len() - reader.cursor) as i64 {
        return Err(malformed(
            file_offset,
            "invalid or truncated switch case table",
        ));
    }
    let case_count = case_count as usize;
    let mut cases = Vec::with_capacity(case_count.min(limit));
    let mut previous_key = None;
    for index in 0..case_count {
        let key = if table {
            first + index as i32
        } else {
            reader.u32()? as i32
        };
        if !table && previous_key.is_some_and(|previous| key <= previous) {
            return Err(malformed(
                file_offset,
                "lookupswitch keys are not strictly increasing",
            ));
        }
        previous_key = Some(key);
        let displacement = reader.u32()? as i32;
        if index < limit {
            cases.push(JvmSwitchCase {
                key,
                target_offset: offset as i64 + i64::from(displacement),
            });
        }
    }
    Ok(JvmOperand::Switch {
        default_target_offset,
        case_count,
        cases,
    })
}

#[rustfmt::skip]
const OPCODES: [&str; 202] = [
    // 0x00
    "nop", "aconst_null", "iconst_m1", "iconst_0", "iconst_1", "iconst_2", "iconst_3", "iconst_4",
    "iconst_5", "lconst_0", "lconst_1", "fconst_0", "fconst_1", "fconst_2", "dconst_0", "dconst_1",
    // 0x10
    "bipush", "sipush", "ldc", "ldc_w", "ldc2_w", "iload", "lload", "fload",
    "dload", "aload", "iload_0", "iload_1", "iload_2", "iload_3", "lload_0", "lload_1",
    // 0x20
    "lload_2", "lload_3", "fload_0", "fload_1", "fload_2", "fload_3", "dload_0", "dload_1",
    "dload_2", "dload_3", "aload_0", "aload_1", "aload_2", "aload_3", "iaload", "laload",
    // 0x30
    "faload", "daload", "aaload", "baload", "caload", "saload", "istore", "lstore",
    "fstore", "dstore", "astore", "istore_0", "istore_1", "istore_2", "istore_3", "lstore_0",
    // 0x40
    "lstore_1", "lstore_2", "lstore_3", "fstore_0", "fstore_1", "fstore_2", "fstore_3", "dstore_0",
    "dstore_1", "dstore_2", "dstore_3", "astore_0", "astore_1", "astore_2", "astore_3", "iastore",
    // 0x50
    "lastore", "fastore", "dastore", "aastore", "bastore", "castore", "sastore", "pop",
    "pop2", "dup", "dup_x1", "dup_x2", "dup2", "dup2_x1", "dup2_x2", "swap",
    // 0x60
    "iadd", "ladd", "fadd", "dadd", "isub", "lsub", "fsub", "dsub",
    "imul", "lmul", "fmul", "dmul", "idiv", "ldiv", "fdiv", "ddiv",
    // 0x70
    "irem", "lrem", "frem", "drem", "ineg", "lneg", "fneg", "dneg",
    "ishl", "lshl", "ishr", "lshr", "iushr", "lushr", "iand", "land",
    // 0x80
    "ior", "lor", "ixor", "lxor", "iinc", "i2l", "i2f", "i2d",
    "l2i", "l2f", "l2d", "f2i", "f2l", "f2d", "d2i", "d2l",
    // 0x90
    "d2f", "i2b", "i2c", "i2s", "lcmp", "fcmpl", "fcmpg", "dcmpl",
    "dcmpg", "ifeq", "ifne", "iflt", "ifge", "ifgt", "ifle", "if_icmpeq",
    // 0xa0
    "if_icmpne", "if_icmplt", "if_icmpge", "if_icmpgt", "if_icmple", "if_acmpeq", "if_acmpne", "goto",
    "jsr", "ret", "tableswitch", "lookupswitch", "ireturn", "lreturn", "freturn", "dreturn",
    // 0xb0
    "areturn", "return", "getstatic", "putstatic", "getfield", "putfield", "invokevirtual", "invokespecial",
    "invokestatic", "invokeinterface", "invokedynamic", "new", "newarray", "anewarray", "arraylength", "athrow",
    // 0xc0
    "checkcast", "instanceof", "monitorenter", "monitorexit", "wide", "multianewarray", "ifnull", "ifnonnull",
    "goto_w", "jsr_w",
];

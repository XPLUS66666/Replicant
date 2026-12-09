//! Original-byte recognition of the audited, locally linked x64 FH4 runtime.
//!
//! Microsoft documents the compressed FuncInfo4 table used by
//! __CxxFrameHandler4. The local entry decodes that format from the first
//! HandlerData DWORD. The linker may also wrap it in a cookie check that
//! reads HandlerData+4 and leaves the original dispatcher context intact.
//! The checks here identify that metadata consumer, not the effects of
//! arbitrary exception callbacks or runtime state.

use sha2::{Digest, Sha256};

use crate::{
    image::Segment,
    pe_metadata::{PeImportIndex, PeImportTable},
};

use super::{ScopeEvidence, gs_check, rel32_target};

pub(super) struct Fh4HandlerProof {
    pub(super) language_data_offset: u64,
    pub(super) gs_after_funcinfo: bool,
    pub(super) witnesses: Vec<ScopeEvidence>,
}

struct Template {
    len: u64,
    references: &'static [usize],
    digest: [u8; 32],
}

#[derive(Clone, Copy)]
struct Body<'data> {
    rva: u64,
    file_offset: u64,
    bytes: &'data [u8],
}

impl Body<'_> {
    fn relative(self, operand: usize) -> Option<u64> {
        rel32_target(self.rva, self.bytes, operand)
    }

    fn dword(self, operand: usize) -> Option<u64> {
        Some(u64::from(u32::from_le_bytes(
            self.bytes
                .get(operand..operand.checked_add(4)?)?
                .try_into()
                .ok()?,
        )))
    }

    fn witness(self, base: u64, start: usize, len: usize) -> Option<ScopeEvidence> {
        let bytes = self.bytes.get(start..start.checked_add(len)?)?;
        Some(ScopeEvidence {
            address: base.checked_add(self.rva)?.checked_add(start as u64)?,
            file_offset: self.file_offset.checked_add(start as u64)?,
            bytes: bytes.to_vec(),
        })
    }
}

/// The wrapper reads this record after the FuncInfo4 pointer. Bits 0 and 1
/// enable the exception and unwind delegates. Bit 2 selects the frame
/// displacement and alignment extension of the common cookie helper.
pub(super) fn verify_security_data<'data>(
    rva: u64,
    base: u64,
    read_xdata: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
) -> Option<(u8, ScopeEvidence)> {
    if !rva.is_multiple_of(4) {
        return None;
    }
    let (offset, first) = read_xdata(rva, 4)?;
    let [flags, ..] = first else {
        return None;
    };
    if first.len() != 4 {
        return None;
    }
    let enabled = flags & 3;
    if enabled == 0 {
        return None;
    }
    let bytes = if flags & 4 == 0 {
        first
    } else {
        let (new_offset, ext) = read_xdata(rva, 12)?;
        if offset != new_offset || ext.len() != 12 || ext.get(..4)? != first {
            return None;
        }
        let alignment = u32::from_le_bytes(ext[8..12].try_into().ok()?);
        if alignment < 16 || !alignment.is_power_of_two() {
            return None;
        }
        ext
    };
    Some((
        enabled,
        ScopeEvidence {
            address: base.checked_add(rva)?,
            file_offset: offset,
            bytes: bytes.to_vec(),
        },
    ))
}

pub(super) fn prove<'data>(
    rva: u64,
    base: u64,
    read_code: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    owner_size: impl Fn(u64) -> Option<u64>,
    mapped_data: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    imports: Option<&PeImportIndex>,
    segments: &[Segment],
) -> Option<Fh4HandlerProof> {
    let imports = imports?;
    let checked = |entry, template: &Template| {
        if owner_size(entry)? != template.len {
            return None;
        }
        let (file_offset, bytes) = read_code(entry, template.len)?;
        matches_body(bytes, template).then_some(Body {
            rva: entry,
            file_offset,
            bytes,
        })
    };
    let named_import = |entry, name| runtime_import(base, entry, name, imports, &mapped_data);

    let mut witnesses = Vec::new();
    let wrapper = checked(rva, &GS_WRAPPER);
    let front = if let Some(wrapper) = wrapper {
        // Only the cookie argument advances by one DWORD. The original
        // ExceptionRecord, EstablisherFrame, Context and DispatcherContext
        // are restored before delegating.
        let gs_proof = gs_check::prove_helper(
            wrapper.relative(0x34)?,
            base,
            &read_code,
            &owner_size,
            &mapped_data,
            Some(imports),
            segments,
        )?;
        let mut gs = gs_proof.into_iter().next()?;
        gs.bytes.truncate(12);
        witnesses.extend([
            wrapper.witness(base, 0x19, 0x1f)?,
            wrapper.witness(base, 0x4d, 0x17)?,
            gs,
        ]);
        checked(wrapper.relative(0x60)?, &FH4_FRONT)?
    } else {
        checked(rva, &FH4_FRONT)?
    };

    let thread_rva = front.relative(0x41)?;
    if front.relative(0x4e)? != thread_rva || front.relative(0x57)? != thread_rva {
        return None;
    }
    let thread = checked(thread_rva, &THREAD_DATA)?;
    let thread_impl = checked(thread.relative(0x5)?, &THREAD_DATA_IMPL)?;
    checked(thread.relative(0x14)?, &THREAD_DATA_FAILURE)?;
    let get_error = named_import(thread_impl.relative(0x26)?, "GetLastError")?;
    let set_error = named_import(thread_impl.relative(0xad)?, "SetLastError")?;

    // The leaf's three compressed-integer sites use the same two 16-byte
    // tables. The RIP-relative base is the image base, so these disp32s are
    // RVAs, independent of where the linker placed the concrete data.
    let decoder = checked(front.relative(0x7b)?, &FUNC_INFO_DECODER)?;
    if decoder.relative(0x21)? != 0 {
        return None;
    }
    let lengths = decoder.dword(0x3f)?;
    let shifts = decoder.dword(0x46)?;
    let check_tables = |body: Body<'_>, locations: &[(usize, usize)]| -> Option<()> {
        for &(length, shift) in locations {
            if body.dword(length)? != lengths || body.dword(shift)? != shifts {
                return None;
            }
        }
        Some(())
    };
    check_tables(decoder, &[(0xa0, 0xa7), (0xf9, 0x100)])?;
    let length_bytes = readonly_table(
        base,
        lengths,
        &[
            0xff, 0xfe, 0xff, 0xfd, 0xff, 0xfe, 0xff, 0xfc, 0xff, 0xfe, 0xff, 0xfd, 0xff, 0xfe,
            0xff, 0xfb,
        ],
        segments,
        &mapped_data,
    )?;
    let shift_bytes = readonly_table(
        base,
        shifts,
        &[25, 18, 25, 11, 25, 18, 25, 4, 25, 18, 25, 11, 25, 18, 25, 0],
        segments,
        &mapped_data,
    )?;

    // Follow the original personality, handler search, and catch activation
    // calls to the true unwind import. The full body shapes fix the other
    // instructions and branches in these frames. They also distinguish the
    // compressed decoder and catch consumer from the neighboring FH3 path.
    let disposition = checked(front.relative(0xae)?, &DISPOSITION_WRAPPER)?;
    if disposition.relative(0x38)? != thread_rva {
        return None;
    }
    let dispatcher = checked(disposition.relative(0x31)?, &DISPATCH)?;
    if dispatcher.relative(0x35)? != thread_rva || dispatcher.relative(0x9c)? != 0 {
        return None;
    }
    check_tables(dispatcher, &[(0xb2, 0xba), (0x121, 0x129), (0x17b, 0x183)])?;
    let finder = checked(dispatcher.relative(0x274)?, &FIND_HANDLER)?;
    let activation = checked(finder.relative(0x3ac)?, &CATCH_ACTIVATION)?;
    let unwind = checked(activation.relative(0xba)?, &UNWIND_BRIDGE)?;
    let unwind_ex = named_import(unwind.relative(0x106)?, "RtlUnwindEx")?;

    // Full exact matching stays inside the reader. Store short original
    // operand windows and import/lookup records rather than copying several
    // kilobytes of identical runtime code into every owner artifact.
    witnesses.extend([
        front.witness(base, 0x5b, 0x24)?,
        front.witness(base, 0xaa, 8)?,
        decoder.witness(base, 0x2e, 8)?,
        decoder.witness(base, 0x56, 0x1e)?,
        length_bytes,
        shift_bytes,
        thread_impl.witness(base, 0x24, 6)?,
        get_error,
        set_error,
        disposition.witness(base, 0x30, 0xc)?,
        dispatcher.witness(base, 0x272, 7)?,
        finder.witness(base, 0x3ab, 5)?,
        activation.witness(base, 0xb9, 5)?,
        unwind.witness(base, 0x104, 6)?,
        unwind_ex,
    ]);
    Some(Fh4HandlerProof {
        language_data_offset: 0,
        gs_after_funcinfo: wrapper.is_some(),
        witnesses,
    })
}

fn matches_body(bytes: &[u8], template: &Template) -> bool {
    if bytes.len() as u64 != template.len {
        return false;
    }
    let mut digest = Sha256::new();
    let mut start = 0;
    for &operand in template.references {
        let Some(chunk) = bytes.get(start..operand) else {
            return false;
        };
        digest.update(chunk);
        digest.update([0_u8; 4]);
        start = operand + 4;
    }
    let Some(chunk) = bytes.get(start..) else {
        return false;
    };
    digest.update(chunk);
    <[u8; 32]>::from(digest.finalize()) == template.digest
}

fn runtime_import<'data>(
    base: u64,
    rva: u64,
    name: &str,
    imports: &PeImportIndex,
    read_data: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
) -> Option<ScopeEvidence> {
    let address = base.checked_add(rva)?;
    let import = imports.get(&address)?;
    let (file_offset, bytes) = read_data(rva, 8)?;
    if import.table != PeImportTable::Ordinary
        || import.slot_address != address
        || import.iat_file_offset != file_offset
        || import.name.as_ref()?.text != name
        || !["kernel32.dll", "kernelbase.dll"]
            .iter()
            .any(|library| import.library.text.eq_ignore_ascii_case(library))
        || bytes.len() != 8
    {
        return None;
    }
    Some(ScopeEvidence {
        address,
        file_offset,
        bytes: bytes.to_vec(),
    })
}

fn readonly_table<'data>(
    base: u64,
    rva: u64,
    expected: &[u8],
    segments: &[Segment],
    read_data: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
) -> Option<ScopeEvidence> {
    let address = base.checked_add(rva)?;
    let len = expected.len() as u64;
    let end = address.checked_add(len)?;
    let mut overlap = segments.iter().filter(|segment| {
        segment.address < end && address < segment.address.saturating_add(segment.memory_size)
    });
    let mapped = overlap.next()?;
    let offset = address.checked_sub(mapped.address)?;
    if !mapped.readable
        || mapped.writable
        || mapped.executable
        || overlap.next().is_some()
        || offset.checked_add(len)? > mapped.file_size.min(mapped.memory_size)
    {
        return None;
    }
    let (file_offset, bytes) = read_data(rva, len)?;
    if file_offset != mapped.file_offset.checked_add(offset)? || bytes != expected {
        return None;
    }
    Some(ScopeEvidence {
        address,
        file_offset,
        bytes: bytes.to_vec(),
    })
}

// SHA-256 fingerprints of the complete audited instruction bodies. Only
// the checked operand fields in each template are normalized. No original
// image address or artifact hash participates in these matches.

const GS_WRAPPER: Template = Template {
    len: 127,
    references: &[0x34, 0x60],
    digest: [
        0x10, 0xdd, 0xd6, 0x54, 0x2c, 0x81, 0x90, 0xb4, 0x78, 0x09, 0x56, 0x93, 0x29, 0x5c, 0xb9,
        0x6b, 0x56, 0xbc, 0xac, 0xa5, 0xce, 0x3f, 0x8d, 0x0e, 0x65, 0x1d, 0x54, 0x4c, 0x04, 0x6e,
        0x16, 0xac,
    ],
};
const FH4_FRONT: Template = Template {
    len: 200,
    references: &[0x41, 0x4e, 0x57, 0x7b, 0xae],
    digest: [
        0xb0, 0x68, 0x50, 0x7c, 0x5a, 0x60, 0x12, 0x14, 0x47, 0xc4, 0xe9, 0x82, 0xf2, 0x35, 0x24,
        0x47, 0x0e, 0x28, 0x7e, 0x29, 0xf4, 0x95, 0x07, 0xe6, 0x4b, 0xd1, 0x10, 0xd8, 0x2d, 0xb4,
        0x61, 0xe2,
    ],
};
const FUNC_INFO_DECODER: Template = Template {
    len: 300,
    references: &[0x21, 0x3f, 0x46, 0xa0, 0xa7, 0xf9, 0x100],
    digest: [
        0x0e, 0x9c, 0x1a, 0x70, 0x8e, 0x8c, 0x7e, 0x8e, 0x16, 0x36, 0x96, 0x52, 0xb7, 0xe6, 0xaf,
        0xba, 0xa2, 0x18, 0x59, 0x78, 0x61, 0x5c, 0x73, 0xcf, 0xf1, 0xa5, 0xb3, 0x36, 0x7d, 0x4b,
        0xe5, 0x4d,
    ],
};
const THREAD_DATA: Template = Template {
    len: 25,
    references: &[0x5, 0x14],
    digest: [
        0x5f, 0x12, 0x1f, 0x53, 0x03, 0x9d, 0xa0, 0x3c, 0x78, 0x1d, 0x92, 0x02, 0x23, 0x14, 0xe9,
        0x1c, 0x25, 0x7e, 0x5d, 0x06, 0x49, 0xb6, 0x70, 0x94, 0x78, 0xe7, 0x3f, 0xcc, 0xc0, 0x7e,
        0x75, 0x7c,
    ],
};
const THREAD_DATA_IMPL: Template = Template {
    len: 201,
    references: &[0x26, 0xad],
    digest: [
        0xdc, 0x90, 0x9b, 0x2c, 0xf1, 0x7a, 0x2e, 0xe1, 0xc4, 0x57, 0x70, 0xbd, 0x3f, 0x3c, 0x6e,
        0xee, 0xff, 0x40, 0x72, 0xd4, 0xb6, 0x56, 0x74, 0x45, 0xe7, 0x2a, 0x35, 0x75, 0x1c, 0x5e,
        0x37, 0x4d,
    ],
};
const THREAD_DATA_FAILURE: Template = Template {
    len: 86,
    references: &[],
    digest: [
        0x5f, 0xf8, 0xf7, 0x38, 0xdf, 0xf7, 0x28, 0xe3, 0x27, 0x54, 0xfc, 0x64, 0xac, 0x74, 0x79,
        0xfb, 0x65, 0xb6, 0x06, 0x5d, 0x6b, 0xd8, 0x65, 0x2d, 0x97, 0x57, 0xb5, 0xea, 0x68, 0xc7,
        0xe2, 0x65,
    ],
};
const DISPOSITION_WRAPPER: Template = Template {
    len: 75,
    references: &[0x31, 0x38],
    digest: [
        0x1d, 0xa1, 0xf6, 0x63, 0x04, 0x4f, 0xfd, 0x41, 0xd1, 0x3f, 0xc0, 0xc0, 0xf3, 0xf3, 0xaf,
        0x03, 0x03, 0x95, 0xd7, 0xfd, 0xcc, 0xf5, 0x65, 0x30, 0xe7, 0x12, 0x63, 0xc7, 0x0b, 0xd8,
        0xe3, 0x3f,
    ],
};
const DISPATCH: Template = Template {
    len: 677,
    references: &[0x35, 0x9c, 0xb2, 0xba, 0x121, 0x129, 0x17b, 0x183, 0x274],
    digest: [
        0x63, 0x68, 0x89, 0x16, 0xb6, 0x19, 0xf4, 0x46, 0x7c, 0x42, 0x99, 0xde, 0x9a, 0x62, 0x38,
        0x7d, 0xfe, 0xef, 0xb7, 0x42, 0x23, 0x73, 0x22, 0xc0, 0x1c, 0xe1, 0x9c, 0xc9, 0xf2, 0x65,
        0xd3, 0x05,
    ],
};
const FIND_HANDLER: Template = Template {
    len: 1335,
    references: &[0x3ac],
    digest: [
        0xb5, 0x38, 0xee, 0x79, 0xc1, 0x05, 0xc7, 0x55, 0x6b, 0xb0, 0x48, 0x71, 0x51, 0xd1, 0x9f,
        0xd9, 0x22, 0xf9, 0x11, 0xb8, 0x8f, 0x2b, 0x24, 0xa7, 0x52, 0x57, 0x50, 0x3d, 0xa1, 0xd8,
        0xa7, 0xc4,
    ],
};
const CATCH_ACTIVATION: Template = Template {
    len: 214,
    references: &[0xba],
    digest: [
        0x31, 0x6b, 0x18, 0xbf, 0x57, 0xdf, 0x55, 0x9c, 0x8d, 0x90, 0xe5, 0x90, 0x23, 0x80, 0x10,
        0x39, 0x09, 0x3d, 0x98, 0x1e, 0xc7, 0x3e, 0x7c, 0x1e, 0x77, 0x1c, 0xae, 0xcc, 0x1c, 0x57,
        0xfe, 0x1c,
    ],
};
const UNWIND_BRIDGE: Template = Template {
    len: 287,
    references: &[0x106],
    digest: [
        0xf9, 0x52, 0xf3, 0xf7, 0x76, 0x84, 0x9a, 0x14, 0x07, 0x16, 0xac, 0xd7, 0xec, 0x94, 0x71,
        0x1f, 0x0f, 0xe2, 0x2b, 0x35, 0x12, 0x1f, 0x2f, 0x49, 0x47, 0x03, 0xa3, 0x82, 0xa8, 0xb0,
        0xf9, 0x78,
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_data_preserves_the_flags_and_original_extension() {
        let data = [0x37, 0, 0, 0, 0xf0, 0xff, 0xff, 0xff, 64, 0, 0, 0];
        let (enabled, evidence) = verify_security_data(0x140, 0x1000, |rva, len| {
            (rva == 0x140).then_some((0x80, data.get(..len as usize)?))
        })
        .unwrap();
        assert_eq!(enabled, 3);
        assert_eq!(evidence.address, 0x1140);
        assert_eq!(evidence.file_offset, 0x80);
        assert_eq!(evidence.bytes, data);

        let short = [0x32, 0, 0, 0];
        let (enabled, evidence) = verify_security_data(0x140, 0x1000, |_, len| {
            (len == 4).then_some((0x80, &short[..]))
        })
        .unwrap();
        assert_eq!(enabled, 2);
        assert_eq!(evidence.bytes, short);
    }

    #[test]
    fn security_data_rejects_misalignment_malformed_extensions_and_no_delegate() {
        let malformed = [0x37, 0, 0, 0, 0xf0, 0xff, 0xff, 0xff, 24, 0, 0, 0];
        let unavailable = |_, len| (len == 4).then_some((0x80, &malformed[..4]));
        assert!(verify_security_data(0x140, 0x1000, unavailable).is_none());
        assert!(
            verify_security_data(0x140, 0x1000, |_, len| {
                Some((0x80, malformed.get(..len as usize)?))
            })
            .is_none()
        );
        assert!(verify_security_data(0x141, 0x1000, |_, _| unreachable!()).is_none());
        assert!(
            verify_security_data(0x140, 0x1000, |_, len| {
                (len == 4).then_some((0x80, &[0x30, 0, 0, 0]))
            })
            .is_none()
        );
    }

    #[test]
    fn exact_templates_ignore_only_the_listed_reference_operand() {
        let bytes = [0xe8, 1, 2, 3, 4, 0xc3];
        let template = Template {
            len: 6,
            references: &[1],
            digest: Sha256::digest([0xe8, 0, 0, 0, 0, 0xc3]).into(),
        };
        assert!(matches_body(&bytes, &template));
        assert!(matches_body(&[0xe8, 9, 8, 7, 6, 0xc3], &template));
        assert!(!matches_body(&[0xe8, 9, 8, 7, 6, 0x90], &template));
        assert!(!matches_body(&bytes[..5], &template));
    }
}

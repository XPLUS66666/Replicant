//! Proof of a bounded x64 CRT stack-cookie language handler with no local continuation.

use super::{ScopeEvidence, matches_template, rel32_target};
use crate::{
    image::Segment,
    pe_metadata::{PeImportIndex, PeImportTable},
};

const GS_ONLY: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, 0x4d, 0x8b, 0x41, 0x38, 0x48, 0x8b, 0xca, 0x49, 0x8b, 0xd1, 0xe8, 0x0d,
    0x00, 0x00, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0xc3,
];
const GS_HELPER: &[u8] = &[
    0x40, 0x53, 0x45, 0x8b, 0x18, 0x48, 0x8b, 0xda, 0x41, 0x83, 0xe3, 0xf8, 0x4c, 0x8b, 0xc9, 0x41,
    0xf6, 0x00, 0x04, 0x4c, 0x8b, 0xd1, 0x74, 0x13, 0x41, 0x8b, 0x40, 0x08, 0x4d, 0x63, 0x50, 0x04,
    0xf7, 0xd8, 0x4c, 0x03, 0xd1, 0x48, 0x63, 0xc8, 0x4c, 0x23, 0xd1, 0x49, 0x63, 0xc3, 0x4a, 0x8b,
    0x14, 0x10, 0x48, 0x8b, 0x43, 0x10, 0x8b, 0x48, 0x08, 0x48, 0x8b, 0x43, 0x08, 0xf6, 0x44, 0x01,
    0x03, 0x0f, 0x74, 0x10, 0x0f, 0xb6, 0x44, 0x01, 0x03, 0xb9, 0xf0, 0xff, 0xff, 0xff, 0x48, 0x23,
    0xc1, 0x4c, 0x03, 0xc8, 0x4c, 0x33, 0xca, 0x49, 0x8b, 0xc9, 0x5b, 0xe9, 0x1c, 0x00, 0x00, 0x00,
];
const CHECK_COOKIE: &[u8] = &[
    0x48, 0x3b, 0x0d, 0xb9, 0xea, 0x07, 0x00, 0x75, 0x10, 0x48, 0xc1, 0xc1, 0x10, 0x66, 0xf7, 0xc1,
    0xff, 0xff, 0x75, 0x01, 0xc3, 0x48, 0xc1, 0xc9, 0x10, 0xe9, 0xb6, 0x09, 0x00, 0x00,
];
const REPORT_FAILURE: &[u8] = &[
    0x48, 0x89, 0x4c, 0x24, 0x08, 0x48, 0x83, 0xec, 0x38, 0xb9, 0x17, 0x00, 0x00, 0x00, 0xff, 0x15,
    0xd8, 0xbe, 0x03, 0x00, 0x85, 0xc0, 0x74, 0x07, 0xb9, 0x02, 0x00, 0x00, 0x00, 0xcd, 0x29, 0x48,
    0x8d, 0x0d, 0xf6, 0x27, 0x08, 0x00, 0xe8, 0xcd, 0x01, 0x00, 0x00, 0x48, 0x8b, 0x44, 0x24, 0x38,
    0x48, 0x89, 0x05, 0xdd, 0x28, 0x08, 0x00, 0x48, 0x8d, 0x44, 0x24, 0x38, 0x48, 0x83, 0xc0, 0x08,
    0x48, 0x89, 0x05, 0x6d, 0x28, 0x08, 0x00, 0x48, 0x8b, 0x05, 0xc6, 0x28, 0x08, 0x00, 0x48, 0x89,
    0x05, 0x37, 0x27, 0x08, 0x00, 0x48, 0x8b, 0x44, 0x24, 0x40, 0x48, 0x89, 0x05, 0x3b, 0x28, 0x08,
    0x00, 0xc7, 0x05, 0x11, 0x27, 0x08, 0x00, 0x09, 0x04, 0x00, 0xc0, 0xc7, 0x05, 0x0b, 0x27, 0x08,
    0x00, 0x01, 0x00, 0x00, 0x00, 0xc7, 0x05, 0x15, 0x27, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb8,
    0x08, 0x00, 0x00, 0x00, 0x48, 0x6b, 0xc0, 0x00, 0x48, 0x8d, 0x0d, 0x0d, 0x27, 0x08, 0x00, 0x48,
    0xc7, 0x04, 0x01, 0x02, 0x00, 0x00, 0x00, 0xb8, 0x08, 0x00, 0x00, 0x00, 0x48, 0x6b, 0xc0, 0x00,
    0x48, 0x8b, 0x0d, 0x45, 0xe0, 0x07, 0x00, 0x48, 0x89, 0x4c, 0x04, 0x20, 0xb8, 0x08, 0x00, 0x00,
    0x00, 0x48, 0x6b, 0xc0, 0x01, 0x48, 0x8b, 0x0d, 0x70, 0xe0, 0x07, 0x00, 0x48, 0x89, 0x4c, 0x04,
    0x20, 0x48, 0x8d, 0x0d, 0xdc, 0x13, 0x05, 0x00, 0xe8, 0xff, 0xfe, 0xff, 0xff, 0x90, 0x48, 0x83,
    0xc4, 0x38, 0xc3,
];
const CAPTURE_CONTEXT: &[u8] = &[
    0x40, 0x53, 0x56, 0x57, 0x48, 0x83, 0xec, 0x40, 0x48, 0x8b, 0xd9, 0xff, 0x15, 0xab, 0xbc, 0x03,
    0x00, 0x48, 0x8b, 0xb3, 0xf8, 0x00, 0x00, 0x00, 0x33, 0xff, 0x45, 0x33, 0xc0, 0x48, 0x8d, 0x54,
    0x24, 0x60, 0x48, 0x8b, 0xce, 0xff, 0x15, 0x99, 0xbc, 0x03, 0x00, 0x48, 0x85, 0xc0, 0x74, 0x3c,
    0x48, 0x8b, 0x54, 0x24, 0x60, 0x48, 0x8d, 0x4c, 0x24, 0x68, 0x48, 0xc7, 0x44, 0x24, 0x38, 0x00,
    0x00, 0x00, 0x00, 0x4c, 0x8b, 0xc8, 0x48, 0x89, 0x4c, 0x24, 0x30, 0x4c, 0x8b, 0xc6, 0x48, 0x8d,
    0x4c, 0x24, 0x70, 0x48, 0x89, 0x4c, 0x24, 0x28, 0x33, 0xc9, 0x48, 0x89, 0x5c, 0x24, 0x20, 0xff,
    0x15, 0x67, 0xbc, 0x03, 0x00, 0xff, 0xc7, 0x83, 0xff, 0x02, 0x7c, 0xae, 0x48, 0x83, 0xc4, 0x40,
    0x5f, 0x5e, 0x5b, 0xc3,
];
const TERMINATE: &[u8] = &[
    0x40, 0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0xd9, 0x33, 0xc9, 0xff, 0x15, 0xf7, 0xbe, 0x03,
    0x00, 0x48, 0x8b, 0xcb, 0xff, 0x15, 0xe6, 0xbe, 0x03, 0x00, 0xff, 0x15, 0xf0, 0xbe, 0x03, 0x00,
    0x48, 0x8b, 0xc8, 0xba, 0x09, 0x04, 0x00, 0xc0, 0x48, 0x83, 0xc4, 0x20, 0x5b, 0x48, 0xff, 0x25,
    0xe4, 0xbe, 0x03, 0x00,
];

/// The common handler reads a four-byte cookie location, with a separate
/// two-DWORD frame displacement/alignment extension when bit 2 is set.
/// Bits 0 and 1 are reserved for wrappers with a language handler.
pub(super) fn verify_owner_data<'data>(
    rva: u64,
    base: u64,
    read_xdata: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
) -> Option<ScopeEvidence> {
    if !rva.is_multiple_of(4) {
        return None;
    }
    let (file_offset, header) = read_xdata(rva, 4)?;
    let flags = *header.first()? & 7;
    let bytes = match flags {
        0 if header.len() == 4 => header,
        4 => {
            let (extended_offset, bytes) = read_xdata(rva, 12)?;
            if extended_offset != file_offset || bytes.len() != 12 || bytes[..4] != *header {
                return None;
            }
            let alignment = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
            if alignment < 16 || !alignment.is_power_of_two() {
                return None;
            }
            bytes
        }
        _ => return None,
    };
    witness(base, rva, file_offset, bytes)
}

/// On return from the helper this entire handler sets EAX to the Windows
/// ExceptionContinueSearch disposition and returns. The helper suppresses a
/// return on fast fail. Neither path selects a continuation in the owner.
pub(super) fn prove_no_continuation<'data>(
    rva: u64,
    base: u64,
    read_code: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    owner_size: impl Fn(u64) -> Option<u64>,
    read_data: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    imports: Option<&PeImportIndex>,
    segments: &[Segment],
) -> Option<Vec<ScopeEvidence>> {
    let handler = checked_body(rva, GS_ONLY, &[0xf], &read_code, &owner_size)?;
    let helper_rva = rel32_target(rva, handler.1, 0xf)?;
    let mut proof = vec![witness(base, rva, handler.0, handler.1)?];
    proof.extend(prove_helper(
        helper_rva, base, read_code, owner_size, read_data, imports, segments,
    )?);
    Some(proof)
}

/// Verify the entire cookie predicate and both failure-reporting paths.
pub(super) fn prove_helper<'data>(
    rva: u64,
    base: u64,
    read_code: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    owner_size: impl Fn(u64) -> Option<u64>,
    read_data: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    imports: Option<&PeImportIndex>,
    segments: &[Segment],
) -> Option<Vec<ScopeEvidence>> {
    let imports = imports?;
    let body = |entry, pattern, relocations: &[usize]| {
        checked_body(entry, pattern, relocations, &read_code, &owner_size)
    };
    let writable = |rva, size| {
        let Some(address) = base.checked_add(rva) else {
            return false;
        };
        segments.iter().any(|segment| {
            segment.readable
                && segment.writable
                && !segment.executable
                && address
                    .checked_sub(segment.address)
                    .and_then(|offset| offset.checked_add(size))
                    .is_some_and(|end| end <= segment.memory_size)
        })
    };
    let verifies_import = |entry, bytes, displacement, name| {
        let slot_rva = rel32_target(entry, bytes, displacement)?;
        let slot_va = base.checked_add(slot_rva)?;
        let (file_offset, _) = read_data(slot_rva, 8)?;
        let import = imports.get(&slot_va)?;
        (import.table == PeImportTable::Ordinary
            && import.slot_address == slot_va
            && import.iat_file_offset == file_offset
            && import.name.as_ref()?.text == name
            && ["kernel32.dll", "kernelbase.dll"]
                .iter()
                .any(|dll| import.library.text.eq_ignore_ascii_case(dll)))
        .then_some(())
    };

    let helper = body(rva, GS_HELPER, &[0x5c])?;
    let cookie_rva = rel32_target(rva, helper.1, 0x5c)?;
    let cookie = body(cookie_rva, CHECK_COOKIE, &[3, 0x1a])?;
    let cookie_data_rva = rel32_target(cookie_rva, cookie.1, 3)?;
    if !writable(cookie_data_rva, 8) {
        return None;
    }
    read_data(cookie_data_rva, 8)?;

    let failure_rva = rel32_target(cookie_rva, cookie.1, 0x1a)?;
    let failure = body(
        failure_rva,
        REPORT_FAILURE,
        &[
            0x10, 0x22, 0x27, 0x33, 0x43, 0x4a, 0x51, 0x5d, 0x63, 0x6d, 0x77, 0x8b, 0xa3, 0xb8,
            0xc4, 0xc9,
        ],
    )?;
    let failure_reference = |offset| rel32_target(failure_rva, failure.1, offset);
    verifies_import(failure_rva, failure.1, 0x10, "IsProcessorFeaturePresent")?;
    let context_rva = failure_reference(0x22)?;
    let record_rva = failure_reference(0x63)?.checked_add(4)?;
    // The legacy CRT populates its own exception record and CONTEXT for
    // reporting. It never writes through the caller's DispatcherContext.
    if !writable(context_rva, 0x4d0)
        || !writable(record_rva, 0x98)
        || (context_rva..context_rva.checked_add(0x4d0)?).contains(&record_rva)
        || (record_rva..record_rva.checked_add(0x98)?).contains(&context_rva)
    {
        return None;
    }
    for (field, start, member, trailing_immediate) in [
        (0x33, context_rva, 0xf8, 0),
        (0x43, context_rva, 0x98, 0),
        (0x4a, context_rva, 0xf8, 0),
        (0x51, record_rva, 0x10, 0),
        (0x5d, context_rva, 0x80, 0),
        // These RIP-relative stores have a four-byte immediate after the RVA
        // operand. Their effective base is the end of that immediate.
        (0x6d, record_rva, 4, 4),
        (0x77, record_rva, 0x18, 4),
        (0x8b, record_rva, 0x20, 0),
        (0xa3, cookie_data_rva, 0, 0),
    ] {
        if failure_reference(field)?.checked_add(trailing_immediate)?
            != start.checked_add(member)?
        {
            return None;
        }
    }
    let complement_rva = failure_reference(0xb8)?;
    if !writable(complement_rva, 8) {
        return None;
    }
    read_data(complement_rva, 8)?;
    let pointers_rva = failure_reference(0xc4)?;
    if writable(pointers_rva, 16) {
        return None;
    }
    let (pointers_offset, pointers) = read_data(pointers_rva, 16)?;
    if pointers.len() != 16
        || u64::from_le_bytes(pointers[..8].try_into().ok()?) != base.checked_add(record_rva)?
        || u64::from_le_bytes(pointers[8..].try_into().ok()?) != base.checked_add(context_rva)?
    {
        return None;
    }

    let capture_rva = failure_reference(0x27)?;
    let capture = body(capture_rva, CAPTURE_CONTEXT, &[0xd, 0x27, 0x61])?;
    for (operand, name) in [
        (0xd, "RtlCaptureContext"),
        (0x27, "RtlLookupFunctionEntry"),
        (0x61, "RtlVirtualUnwind"),
    ] {
        verifies_import(capture_rva, capture.1, operand, name)?;
    }

    let terminate_rva = failure_reference(0xc9)?;
    let terminate = body(terminate_rva, TERMINATE, &[0xd, 0x16, 0x1c, 0x30])?;
    for (operand, name) in [
        (0xd, "SetUnhandledExceptionFilter"),
        (0x16, "UnhandledExceptionFilter"),
        (0x1c, "GetCurrentProcess"),
        (0x30, "TerminateProcess"),
    ] {
        verifies_import(terminate_rva, terminate.1, operand, name)?;
    }

    [
        (rva, helper),
        (cookie_rva, cookie),
        (failure_rva, failure),
        (capture_rva, capture),
        (terminate_rva, terminate),
        (pointers_rva, (pointers_offset, pointers)),
    ]
    .into_iter()
    .map(|(address, (file_offset, bytes))| witness(base, address, file_offset, bytes))
    .collect()
}

fn checked_body<'data>(
    rva: u64,
    pattern: &[u8],
    relocations: &[usize],
    read_code: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    owner_size: impl Fn(u64) -> Option<u64>,
) -> Option<(u64, &'data [u8])> {
    let length = pattern.len() as u64;
    if owner_size(rva) != Some(length) {
        return None;
    }
    let (offset, bytes) = read_code(rva, length)?;
    matches_template(bytes, pattern, relocations).then_some((offset, bytes))
}

fn witness(base: u64, rva: u64, file_offset: u64, bytes: &[u8]) -> Option<ScopeEvidence> {
    Some(ScopeEvidence {
        address: base.checked_add(rva)?,
        file_offset,
        bytes: bytes.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_metadata::{PeImportTarget, PeString};
    use std::collections::BTreeMap;

    #[test]
    fn gs_payload_requires_a_bounded_valid_alignment_extension() {
        let check = |words: &[u8]| {
            verify_owner_data(0x1000, 0x140000000, |rva, size| {
                (rva == 0x1000)
                    .then(|| words.get(..size as usize).map(|bytes| (0x200, bytes)))
                    .flatten()
            })
        };
        let simple = 0x28_u32.to_le_bytes();
        assert_eq!(check(&simple).unwrap().bytes, simple);
        assert!(check(&0x29_u32.to_le_bytes()).is_none());
        let extended: Vec<_> = [0x22c_u32, 0x40, 0x20]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        assert_eq!(check(&extended).unwrap().bytes, extended);
        assert!(check(&extended[..11]).is_none());
        let mut malformed = extended;
        malformed[8] = 0x30;
        assert!(check(&malformed).is_none());
    }

    #[test]
    fn proves_no_continuation_only_with_complete_original_bodies_and_named_imports() {
        const BASE: u64 = 0x180000000;
        let mut code = BTreeMap::from([
            (0xef7a4, GS_ONLY.to_vec()),
            (0xef7c4, GS_HELPER.to_vec()),
            (0xef840, CHECK_COOKIE.to_vec()),
            (0xf0214, REPORT_FAILURE.to_vec()),
            (0xf040c, CAPTURE_CONTEXT.to_vec()),
            (0xf01e0, TERMINATE.to_vec()),
        ]);
        let pointers = [BASE + 0x172990, BASE + 0x172a30]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect();
        let mut data = BTreeMap::from([
            (0x16e300, vec![0; 8]),
            (0x16e340, vec![0; 8]),
            (0x1416b8, pointers),
        ]);
        let mut imports = PeImportIndex::new();
        for (slot, name) in [
            (0x12c100, "IsProcessorFeaturePresent"),
            (0x12c0c8, "RtlCaptureContext"),
            (0x12c0d0, "RtlLookupFunctionEntry"),
            (0x12c0d8, "RtlVirtualUnwind"),
            (0x12c0e8, "SetUnhandledExceptionFilter"),
            (0x12c0e0, "UnhandledExceptionFilter"),
            (0x12c0f0, "GetCurrentProcess"),
            (0x12c0f8, "TerminateProcess"),
        ] {
            data.insert(slot, vec![0; 8]);
            imports.insert(
                BASE + slot,
                PeImportTarget {
                    slot_address: BASE + slot,
                    iat_file_offset: slot,
                    descriptor_file_offset: 0,
                    lookup_file_offset: 0,
                    library: PeString {
                        text: "KERNEL32.dll".into(),
                        file_offset: 0,
                    },
                    name: Some(PeString {
                        text: name.into(),
                        file_offset: 0,
                    }),
                    ordinal: None,
                    table: PeImportTable::Ordinary,
                },
            );
        }
        let writable = [Segment {
            name: None,
            address: BASE + 0x16e000,
            memory_size: 0x5ac4,
            file_offset: 0,
            file_size: 0x4000,
            readable: true,
            writable: true,
            executable: false,
        }];
        let prove = |code: &BTreeMap<u64, Vec<u8>>,
                     data: &BTreeMap<u64, Vec<u8>>,
                     imports: &PeImportIndex| {
            prove_no_continuation(
                0xef7a4,
                BASE,
                |rva, size| Some((rva, code.get(&rva)?.get(..size as usize)?)),
                |rva| Some(code.get(&rva)?.len() as u64),
                |rva, size| Some((rva, data.get(&rva)?.get(..size as usize)?)),
                Some(imports),
                &writable,
            )
        };
        assert_eq!(prove(&code, &data, &imports).unwrap().len(), 7);
        let fail_api = BASE + 0x12c0f8;
        let valid = imports.remove(&fail_api).unwrap();
        assert!(prove(&code, &data, &imports).is_none());
        imports.insert(fail_api, valid);
        data.get_mut(&0x1416b8).unwrap()[0] ^= 1;
        assert!(prove(&code, &data, &imports).is_none());
        data.get_mut(&0x1416b8).unwrap()[0] ^= 1;
        code.get_mut(&0xef7a4).unwrap()[0x14] ^= 1;
        assert!(prove(&code, &data, &imports).is_none());
    }
}

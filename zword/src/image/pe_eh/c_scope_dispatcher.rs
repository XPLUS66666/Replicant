use sha2::{Digest, Sha256};

use super::ScopeEvidence;

const DISPATCH_LEN: u64 = 0x217;
const DISPATCH: [u8; 32] = [
    0x15, 0xff, 0x20, 0x79, 0x12, 0xdd, 0x86, 0x59, 0xe4, 0x33, 0x8d, 0x78, 0x64, 0xa4, 0xea, 0xe6,
    0xc1, 0x5c, 0x39, 0x6c, 0x03, 0x5a, 0x0e, 0xf5, 0x40, 0x8c, 0xb6, 0xa3, 0x61, 0x61, 0x7d, 0x45,
];
const CONTEXT_GUARD: [u8; 32] = [
    0x6d, 0xcb, 0x04, 0x33, 0x68, 0xef, 0x02, 0xc9, 0x0d, 0xd3, 0xd5, 0x53, 0x35, 0xad, 0x5a, 0x16,
    0xf7, 0xff, 0x69, 0x47, 0x1e, 0xa1, 0x17, 0xe9, 0x4d, 0xd9, 0x7a, 0x81, 0x1d, 0xec, 0x6b, 0xd6,
];
const NONWRITABLE_SLOT: [u8; 32] = [
    0x92, 0xab, 0xa7, 0x00, 0xac, 0x22, 0x48, 0x5c, 0x83, 0x1d, 0x94, 0xf4, 0x58, 0x38, 0x90, 0xad,
    0x0a, 0x49, 0x5c, 0xf1, 0x70, 0x90, 0xb1, 0x65, 0x02, 0x54, 0x44, 0x94, 0xc6, 0x60, 0x2b, 0x59,
];
const PE_HEADER_CHECK: [u8; 32] = [
    0x01, 0x6c, 0xb9, 0xaa, 0xd3, 0x54, 0xce, 0x43, 0x0c, 0x7f, 0x2b, 0x3e, 0x8f, 0xb5, 0x16, 0x2c,
    0xbf, 0x6d, 0x40, 0xb6, 0x2b, 0xbb, 0x82, 0x47, 0x3c, 0xc6, 0x1d, 0xd5, 0x8f, 0x99, 0xe3, 0x64,
];
const SECTION_LOOKUP: [u8; 32] = [
    0xd2, 0x37, 0xd0, 0xe8, 0x6c, 0xcb, 0x30, 0x38, 0x7b, 0x8c, 0x87, 0x66, 0xa2, 0xa5, 0x92, 0xc7,
    0x2c, 0xf7, 0xe9, 0x89, 0xf3, 0x3f, 0xdd, 0x0f, 0x4d, 0x47, 0xd3, 0x19, 0xda, 0xeb, 0x7f, 0x85,
];
const NOTIFY: [u8; 32] = [
    0xa2, 0x56, 0x1b, 0x2d, 0xd2, 0x9b, 0xf2, 0x12, 0x94, 0xa1, 0xd8, 0x19, 0xc1, 0x48, 0xad, 0x45,
    0xc5, 0x99, 0xdc, 0x88, 0x1d, 0x22, 0x9a, 0xfc, 0x43, 0xde, 0x0f, 0xa4, 0x4e, 0x02, 0xf9, 0x48,
];

/// Recognize the audited local C scope dispatcher variant. Its intact body
/// reads the count and four DWORDs per row from DispatcherContext.HandlerData,
/// subtracts ImageBase from ControlPc, and separates filter dispatch from
/// unwind using ExceptionFlags. On acceptance it passes ImageBase+JumpTarget
/// to the independently named RtlUnwindEx. A zero JumpTarget denotes a
/// termination callback. Callers still treat callbacks and actual dispatch
/// outcomes as partial, including the optional C++ destruction callback.
///
/// The fingerprints retain all relative operands. Each resolved direct callee
/// is checked at the resulting executable address, including two leaf helpers
/// of the PE section check and the terminal RET of the notification stub.
/// These checks are specific to this emitted layout.
pub(super) fn prove_c_scope_handler<'data>(
    rva: u64,
    base: u64,
    read_code: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    owner_size: impl Fn(u64) -> Option<u64>,
    named_unwind_slot: impl Fn(u64) -> Option<ScopeEvidence>,
) -> Option<Vec<ScopeEvidence>> {
    if owner_size(rva)? != DISPATCH_LEN {
        return None;
    }

    let mut witnesses = Vec::new();
    let mut check = |start, len, digest| {
        let (offset, bytes) = read_code(start, len)?;
        if bytes.len() as u64 != len {
            return None;
        }
        let matches = match digest {
            Some(digest) => <[u8; 32]>::from(Sha256::digest(bytes)) == digest,
            None => bytes == [0xc3],
        };
        if !matches {
            return None;
        }
        let mut start = start;
        let mut offset = offset;
        for chunk in bytes.chunks(256) {
            witnesses.push(ScopeEvidence {
                address: base.checked_add(start)?,
                file_offset: offset,
                bytes: chunk.to_vec(),
            });
            start = start.checked_add(chunk.len() as u64)?;
            offset = offset.checked_add(chunk.len() as u64)?;
        }
        Some(bytes)
    };

    let dispatch = check(rva, DISPATCH_LEN, Some(DISPATCH))?;
    let context_guard = rel32(rva, dispatch, 0x2b, &[0xe8])?;
    check(context_guard, 0x37, Some(CONTEXT_GUARD))?;

    let slot_check_rva = rel32(rva, dispatch, 0xc2, &[0xe8])?;
    let slot_check = check(slot_check_rva, 0x4a, Some(NONWRITABLE_SLOT))?;
    // The slot check inspects this PE's headers and section flags.
    if rel32(slot_check_rva, slot_check, 0xd, &[0x48, 0x8d, 0x3d])? != 0 {
        return None;
    }
    let header_check = rel32(slot_check_rva, slot_check, 0x17, &[0xe8])?;
    check(header_check, 0x2b, Some(PE_HEADER_CHECK))?;
    let section_lookup = rel32(slot_check_rva, slot_check, 0x29, &[0xe8])?;
    check(section_lookup, 0x44, Some(SECTION_LOOKUP))?;

    let notify_rva = rel32(rva, dispatch, 0xef, &[0xe8])?;
    let notify = check(notify_rva, 0x1b, Some(NOTIFY))?;
    check(rel32(notify_rva, notify, 0x16, &[0xe9])?, 1, None)?;
    let after_unwind = rel32(rva, dispatch, 0x122, &[0xe8])?;
    check(after_unwind, 1, None)?;

    let unwind_slot = rel32(rva, dispatch, 0x11c, &[0xff, 0x15])?;
    let slot = named_unwind_slot(unwind_slot)?;
    if slot.address != base.checked_add(unwind_slot)? || slot.bytes.len() != 8 {
        return None;
    }
    witnesses.push(slot);
    Some(witnesses)
}

fn rel32(rva: u64, bytes: &[u8], instruction: usize, opcode: &[u8]) -> Option<u64> {
    let displacement = instruction.checked_add(opcode.len())?;
    if bytes.get(instruction..displacement)? != opcode {
        return None;
    }
    let next = displacement.checked_add(4)?;
    let delta = i32::from_le_bytes(bytes.get(displacement..next)?.try_into().ok()?);
    rva.checked_add(next as u64)?
        .checked_add_signed(i64::from(delta))
}

//! Original-byte witnesses for the register contract of the Darwin ARM64
//! stack-check import. The observed authentication check is still lifted.
use std::collections::BTreeMap;

use crate::analysis::{FunctionGraph, InstructionRecord};
use crate::macho_fixups::{
    FixupSource, FixupStatus, FixupTable, FixupTarget, PacKey, PointerAuth, format,
};

use super::calls::CalleeSource;

pub(super) const LIBSYSTEM: &str = "/usr/lib/libSystem.B.dylib";
pub(super) const SYMBOL: &str = "___chkstk_darwin";
const BLRAA_X16_X17: u32 = 0xd73f_0a11;

fn inline_slot(address: u64, words: [u32; 4]) -> Option<u64> {
    let [adrp, add, load, branch] = words;
    if !address.is_multiple_of(4)
        || adrp & 0x9f00_001f != 0x9000_0011
        || add & 0xffc0_03ff != 0x9100_0231
        || load != 0xf940_0230
        || branch != BLRAA_X16_X17
    {
        return None;
    }
    let immediate = (((adrp >> 5) & 0x7ffff) << 2) | ((adrp >> 29) & 3);
    let signed_pages = i64::from(((immediate << 11) as i32) >> 11);
    (address & !0xfff)
        .checked_add_signed(signed_pages << 12)?
        .checked_add(u64::from((add >> 10) & 0xfff))
        .filter(|slot| slot.is_multiple_of(8))
}

fn recorded_word(record: &InstructionRecord) -> Option<u32> {
    if record.size != 4 || record.bytes.len() != 8 {
        return None;
    }
    u32::from_str_radix(&record.bytes, 16)
        .ok()
        .map(u32::swap_bytes)
}

fn recorded_slot(window: &[InstructionRecord]) -> Option<(u64, u64)> {
    let [adrp, add, load, call] = window else {
        return None;
    };
    if call.flow != "indirect_call"
        || adrp.address.checked_add(4) != Some(add.address)
        || add.address.checked_add(4) != Some(load.address)
        || load.address.checked_add(4) != Some(call.address)
        || [adrp, add, load].iter().any(|record| record.flow != "next")
    {
        return None;
    }
    let slot = inline_slot(
        adrp.address,
        [
            recorded_word(adrp)?,
            recorded_word(add)?,
            recorded_word(load)?,
            recorded_word(call)?,
        ],
    )?;
    Some((call.address, slot))
}

pub(super) fn candidates(graph: &FunctionGraph) -> impl Iterator<Item = (u64, u64)> + '_ {
    let macho_arm64 = graph.format == "macho" && graph.architecture == "aarch64";
    macho_arm64
        .then_some(graph.blocks.as_slice())
        .into_iter()
        .flatten()
        .flat_map(|block| block.instructions.windows(4))
        .filter_map(recorded_slot)
}

pub(super) fn verified_calls(
    graph: &FunctionGraph,
    callees: &dyn CalleeSource,
) -> BTreeMap<u64, u64> {
    candidates(graph)
        .filter(|&(_, slot)| callees.darwin_stack_check_slot(slot))
        .collect()
}

pub(super) fn valid_header(header: &[u8]) -> bool {
    let field = |offset| {
        header
            .get(offset..offset + 4)
            .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
    };
    field(0) == Some(0xfeed_facf)
        && field(4) == Some(0x0100_000c)
        && field(8).is_some_and(|subtype| subtype & 0x00ff_ffff == 2)
        && field(24).is_some_and(|flags| flags & 0x180 == 0x80)
}

pub(super) fn exact_system_binding(table: &FixupTable, slot: u64) -> bool {
    if table.status != FixupStatus::Complete
        || table.source != Some(FixupSource::ChainedFixups)
        || !table.sections.iter().any(|section| {
            section.segment == "__DATA_CONST"
                && section.name == "__auth_ptr"
                && slot
                    .checked_sub(section.address)
                    .and_then(|offset| offset.checked_add(8))
                    .is_some_and(|end| end <= section.size)
        })
    {
        return false;
    }
    let Some(fixup) = table.at(slot) else {
        return false;
    };
    let FixupTarget::Bind { import, addend: 0 } = fixup.target else {
        return false;
    };
    fixup.width == 8
        && matches!(
            fixup.format,
            format::ARM64E | format::ARM64E_USERLAND | format::ARM64E_USERLAND24
        )
        && fixup.auth
            == Some(PointerAuth {
                key: PacKey::Ia,
                diversity: 0,
                address_diversity: true,
            })
        && table.import(import).is_some_and(|import| {
            import.name.as_deref() == Some(SYMBOL)
                && import.library.as_deref() == Some(LIBSYSTEM)
                && table.is_regular_library_load(import.library_ordinal)
                && import.addend == 0
                && !import.weak
        })
}

#[cfg(test)]
#[path = "callees_chkstk_tests.rs"]
mod tests;

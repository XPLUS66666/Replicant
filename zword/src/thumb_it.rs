use iced_x86::FlowControl;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThumbItSlot {
    pub origin: u64,
    pub condition: u8,
    pub last: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ThumbItStep {
    Instruction {
        slot: Option<ThumbItSlot>,
        flow: Option<FlowControl>,
        it_start: bool,
    },
    Invalid,
}

#[derive(Default)]
pub(crate) struct ThumbItState {
    bits: u8,
    origin: u64,
    expected_address: u64,
}

pub(crate) fn is_thumb_it_start(bytes: &[u8]) -> bool {
    let Some(&[encoding, 0xbf]) = bytes.first_chunk::<2>() else {
        return false;
    };
    let mask = encoding & 0xf;
    let condition = encoding >> 4;
    mask != 0 && condition != 15 && (condition != 14 || mask.count_ones() == 1)
}

impl ThumbItState {
    pub(crate) fn active(&self) -> bool {
        self.bits != 0
    }

    pub(crate) fn slot_at(&self, address: u64) -> Option<ThumbItSlot> {
        (self.active() && address == self.expected_address).then_some(ThumbItSlot {
            origin: self.origin,
            condition: self.bits >> 4,
            last: self.bits & 7 == 0,
        })
    }

    pub(crate) fn step(
        &mut self,
        address: u64,
        bytes: &[u8],
        raw_flow: Option<FlowControl>,
    ) -> ThumbItStep {
        let Some(&[lo, hi]) = bytes.first_chunk::<2>() else {
            return self.invalidate();
        };
        let first = u16::from_le_bytes([lo, hi]);
        let width = if first >= 0xe800 { 4 } else { 2 };
        if bytes.len() < width || (self.active() && address != self.expected_address) {
            return self.invalidate();
        }

        // BFx0 encodes hints. The IT encoding has a nonzero low nibble.
        if hi == 0xbf && lo & 0xf != 0 {
            if self.active() || !is_thumb_it_start(bytes) {
                return self.invalidate();
            }
            let Some(next) = address.checked_add(2) else {
                return self.invalidate();
            };
            self.bits = lo;
            self.origin = address;
            self.expected_address = next;
            return ThumbItStep::Instruction {
                slot: None,
                flow: Some(FlowControl::Next),
                it_start: true,
            };
        }

        let mut flow = raw_flow;
        let slot = if let Some(slot) = self.slot_at(address) {
            // CBZ/CBNZ and the encodings of B with an explicit condition are
            // forbidden even in the last slot. Consult the bytes in case the
            // stateless decoder could not classify the instruction.
            let explicit_condition = if width == 2 {
                (0xd000..=0xddff).contains(&first) || first & 0xf500 == 0xb100
            } else {
                let second = u16::from_le_bytes([bytes[2], bytes[3]]);
                first & 0xf800 == 0xf000 && (first >> 6) & 0xf < 14 && second & 0xd000 == 0x8000
            };
            if explicit_condition
                || (!slot.last && !matches!(raw_flow, None | Some(FlowControl::Next)))
            {
                return self.invalidate();
            }
            // BKPT ignores ITSTATE and always raises a debug exception.
            if slot.condition != 14
                && first & 0xff00 != 0xbe00
                && matches!(
                    raw_flow,
                    Some(
                        FlowControl::UnconditionalBranch
                            | FlowControl::IndirectBranch
                            | FlowControl::Return
                            | FlowControl::Interrupt
                            | FlowControl::Exception
                    )
                )
            {
                flow = Some(FlowControl::ConditionalBranch);
            }
            if slot.last {
                self.bits = 0;
            } else {
                let Some(next) = address.checked_add(width as u64) else {
                    return self.invalidate();
                };
                // ITAdvance preserves the high three bits of the condition
                // and shifts the remaining five bits to select the next slot.
                self.bits = (self.bits & 0xe0) | ((self.bits << 1) & 0x1f);
                self.expected_address = next;
            }
            Some(slot)
        } else {
            None
        };

        ThumbItStep::Instruction {
            slot,
            flow,
            it_start: false,
        }
    }

    fn invalidate(&mut self) -> ThumbItStep {
        self.bits = 0;
        ThumbItStep::Invalid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advances_then_and_else_conditions_by_instruction_width() {
        let mut state = ThumbItState::default();
        // ITTET NE: the low condition bit is 1 for THEN and 0 for ELSE.
        assert_eq!(
            state.step(100, &[0x1b, 0xbf], None),
            ThumbItStep::Instruction {
                slot: None,
                flow: Some(FlowControl::Next),
                it_start: true,
            },
        );
        for (address, bytes, condition, last) in [
            (102, &[0x00, 0xbf][..], 1, false),
            (104, &[0xaf, 0xf3, 0x00, 0x80][..], 1, false),
            (108, &[0x00, 0xbf][..], 0, false),
            (110, &[0x00, 0xbf][..], 1, true),
        ] {
            assert_eq!(
                state.step(address, bytes, Some(FlowControl::Next)),
                ThumbItStep::Instruction {
                    slot: Some(ThumbItSlot {
                        origin: 100,
                        condition,
                        last,
                    }),
                    flow: Some(FlowControl::Next),
                    it_start: false,
                },
            );
        }
        assert!(!state.active());
        assert_eq!(
            state.step(112, &[0x00, 0xbf], Some(FlowControl::Next)),
            ThumbItStep::Instruction {
                slot: None,
                flow: Some(FlowControl::Next),
                it_start: false,
            },
        );
    }

    #[test]
    fn validates_masks_and_rejects_nesting_gaps_and_truncation() {
        let mut state = ThumbItState::default();
        for illegal in [0xf8, 0xec] {
            assert_eq!(state.step(0, &[illegal, 0xbf], None), ThumbItStep::Invalid);
            assert!(!state.active());
        }
        for (address, bytes) in [
            (2, &[0x08, 0xbf][..]),
            (4, &[0x00, 0xbf][..]),
            (2, &[0x00][..]),
            (2, &[0x00, 0xf0][..]),
        ] {
            state.step(0, &[0x08, 0xbf], None);
            assert_eq!(state.step(address, bytes, None), ThumbItStep::Invalid);
            assert!(!state.active());
        }
    }

    #[test]
    fn rejects_forbidden_branches_even_with_no_decoder_flow() {
        let mut state = ThumbItState::default();
        for bytes in [
            &[0x00, 0xb1][..],
            &[0x00, 0xb9][..],
            &[0x00, 0xd0][..],
            &[0x00, 0xf0, 0x00, 0x80][..],
        ] {
            state.step(0, &[0x08, 0xbf], None);
            assert_eq!(state.step(2, bytes, None), ThumbItStep::Invalid);
        }
        state.step(0, &[0x04, 0xbf], None);
        assert_eq!(
            state.step(2, &[0x70, 0x47], Some(FlowControl::Return)),
            ThumbItStep::Invalid,
        );
    }

    #[test]
    fn conditionalizes_last_slot_control_flow_and_retains_calls() {
        let mut state = ThumbItState::default();
        for (mask, bytes, raw, effective) in [
            (
                0x08,
                &[0x00, 0xe0][..],
                FlowControl::UnconditionalBranch,
                FlowControl::ConditionalBranch,
            ),
            (
                0x08,
                &[0x70, 0x47][..],
                FlowControl::Return,
                FlowControl::ConditionalBranch,
            ),
            (
                0x08,
                &[0x00, 0xde][..],
                FlowControl::Exception,
                FlowControl::ConditionalBranch,
            ),
            (
                0x08,
                &[0x00, 0xbe][..],
                FlowControl::Exception,
                FlowControl::Exception,
            ),
            (
                0xe8,
                &[0x70, 0x47][..],
                FlowControl::Return,
                FlowControl::Return,
            ),
            (
                0x08,
                &[0x00, 0xf0, 0x00, 0xf8][..],
                FlowControl::Call,
                FlowControl::Call,
            ),
        ] {
            state.step(0, &[mask, 0xbf], None);
            assert_eq!(
                state.step(2, bytes, Some(raw)),
                ThumbItStep::Instruction {
                    slot: Some(ThumbItSlot {
                        origin: 0,
                        condition: mask >> 4,
                        last: true,
                    }),
                    flow: Some(effective),
                    it_start: false,
                },
            );
        }
    }
}

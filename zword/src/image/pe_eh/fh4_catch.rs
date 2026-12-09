//! Recognize one small FH4 catch shape with no normal continuation.

use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Mnemonic};

use super::{handler_flow::Target, rel32_target};

pub(super) const MAX_CATCH_BYTES: u64 = 128;

/// A straight-line funclet ending in a call with both MSVC x64 exception
/// arguments zero. The caller verifies `_CxxThrowException` is the target.
pub(super) fn terminal_rethrow_call(bytes: &[u8], rva: u64) -> Option<Target> {
    let mut decoder = Decoder::with_ip(64, bytes, rva, DecoderOptions::NONE);
    let mut last = None;
    let mut null_arguments = 0;
    while decoder.can_decode() {
        let start = decoder.position();
        let instruction = decoder.decode();
        let encoded = &bytes[start..decoder.position()];
        match instruction.code() {
            Code::Call_rel32_64 => {
                last = match encoded {
                    [0xe8, _, _, _, _] if null_arguments == 3 => {
                        rel32_target(instruction.ip(), encoded, 1).map(Target::Direct)
                    }
                    _ => None,
                };
                null_arguments = 0;
            }
            Code::Call_rm64 => {
                last = match encoded {
                    [0xff, 0x15, _, _, _, _] if null_arguments == 3 => {
                        rel32_target(instruction.ip(), encoded, 2).map(Target::Slot)
                    }
                    _ => None,
                };
                null_arguments = 0;
            }
            _ if instruction.mnemonic() == Mnemonic::Nop => {}
            _ if !instruction.is_invalid() && instruction.flow_control() == FlowControl::Next => {
                last = None;
                // A 32-bit XOR clears the full argument register on x64.
                null_arguments = match encoded {
                    [0x31 | 0x33, 0xc9] => null_arguments | 1,
                    [0x31 | 0x33, 0xd2] => null_arguments | 2,
                    _ => 0,
                };
            }
            _ => return None,
        }
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_only_a_terminal_near_call_on_a_straight_line() {
        let classify = |code| terminal_rethrow_call(code, 0x1000);
        assert_eq!(
            classify(&[0x33, 0xd2, 0x33, 0xc9, 0xe8, 0x07, 0, 0, 0, 0x90][..]),
            Some(Target::Direct(0x1010))
        );
        assert_eq!(
            classify(&[0x31, 0xc9, 0x31, 0xd2, 0xff, 0x15, 0xf6, 0x0f, 0, 0][..]),
            Some(Target::Slot(0x2000))
        );
        for suffix in [
            &[0xe8, 0, 0, 0, 0, 0xc3][..],   // Return after the call.
            &[0xe8, 0, 0, 0, 0, 0x31, 0xc0], // No terminal call.
            &[0x64, 0xff, 0x15, 0, 0, 0, 0], // Segment override.
            &[0xff, 0x15, 0],                // Truncated instruction.
            &[0xff, 0xc1, 0xe8, 0, 0, 0, 0], // RCX is no longer null.
        ] {
            let mut code = vec![0x33, 0xd2, 0x33, 0xc9];
            code.extend(suffix);
            assert_eq!(terminal_rethrow_call(&code, 0x1000), None);
        }
        for prefix in [&[0x74, 0x05][..], &[0xc3][..]] {
            let mut code = prefix.to_vec();
            code.extend([0x33, 0xd2, 0x33, 0xc9, 0xe8, 0, 0, 0, 0]);
            assert_eq!(terminal_rethrow_call(&code, 0x1000), None);
        }
        assert_eq!(classify(&[0xe8, 0, 0, 0, 0][..]), None);
    }
}

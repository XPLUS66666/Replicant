//! GDB remote serial protocol framing: packets `$payload#cc`, acknowledgments
//! `+`/`-`, notifications `%payload#cc`, run-length encoding and the binary
//! escape. Every byte comes from a debug server and is untrusted: lengths,
//! noise and run-length counts are bounded, and malformed input is an error,
//! never a panic.

use std::fmt;

/// Largest packet payload accepted, raw or after run-length expansion.
pub const MAX_PACKET: usize = 1 << 20;
/// Bytes outside any packet tolerated while waiting for one.
pub const MAX_NOISE: usize = 64 * 1024;

/// A framing or decoding fault in what the server sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError(pub String);

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProtocolError {}

fn fault(message: impl Into<String>) -> ProtocolError {
    ProtocolError(message.into())
}

/// One unit read from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Ack,
    Nack,
    /// A packet with a valid checksum: its payload, still run-length encoded
    /// and escaped as sent.
    Packet(Vec<u8>),
    /// An asynchronous notification (`%...#cc`), non-stop mode only.
    Notification(Vec<u8>),
    /// A packet whose checksum did not match.
    BadChecksum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Body {
        notification: bool,
    },
    Checksum {
        notification: bool,
        high: Option<u8>,
    },
}

/// Incremental parser of the byte stream from a server.
#[derive(Debug)]
pub struct Framer {
    state: State,
    body: Vec<u8>,
    sum: u8,
    noise: usize,
}

impl Default for Framer {
    fn default() -> Self {
        Self {
            state: State::Idle,
            body: Vec::new(),
            sum: 0,
            noise: 0,
        }
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl Framer {
    /// Feed bytes; complete events are appended to `events`. Returns the
    /// number of bytes consumed, which is all of them unless an error
    /// stops the parse (the framer is then reset to idle).
    pub fn feed(&mut self, bytes: &[u8], events: &mut Vec<Event>) -> Result<(), ProtocolError> {
        for &byte in bytes {
            if let Err(error) = self.step(byte, events) {
                self.reset();
                return Err(error);
            }
        }
        Ok(())
    }

    /// Forget a partial packet and the noise count.
    pub fn reset(&mut self) {
        self.state = State::Idle;
        self.body.clear();
        self.sum = 0;
        self.noise = 0;
    }

    /// True when no packet is in progress.
    pub fn idle(&self) -> bool {
        self.state == State::Idle
    }

    fn step(&mut self, byte: u8, events: &mut Vec<Event>) -> Result<(), ProtocolError> {
        match self.state {
            State::Idle => match byte {
                b'+' => events.push(Event::Ack),
                b'-' => events.push(Event::Nack),
                b'$' | b'%' => {
                    self.state = State::Body {
                        notification: byte == b'%',
                    };
                    self.body.clear();
                    self.sum = 0;
                    self.noise = 0;
                }
                _ => {
                    self.noise += 1;
                    if self.noise > MAX_NOISE {
                        return Err(fault(format!(
                            "more than {MAX_NOISE} bytes outside any packet"
                        )));
                    }
                }
            },
            State::Body { notification } => {
                if byte == b'#' {
                    self.state = State::Checksum {
                        notification,
                        high: None,
                    };
                } else if byte == b'$' {
                    // A new packet start inside a packet: the old one was cut.
                    // GDB restarts on it; so do we.
                    self.body.clear();
                    self.sum = 0;
                } else {
                    if self.body.len() >= MAX_PACKET {
                        return Err(fault(format!(
                            "packet longer than {MAX_PACKET} bytes before its checksum"
                        )));
                    }
                    self.body.push(byte);
                    self.sum = self.sum.wrapping_add(byte);
                }
            }
            State::Checksum { notification, high } => {
                let Some(digit) = hex_value(byte) else {
                    // Not a checksum digit: the packet is damaged.
                    self.state = State::Idle;
                    self.body.clear();
                    events.push(Event::BadChecksum);
                    return Ok(());
                };
                match high {
                    None => {
                        self.state = State::Checksum {
                            notification,
                            high: Some(digit),
                        }
                    }
                    Some(high) => {
                        let expected = (high << 4) | digit;
                        let body = std::mem::take(&mut self.body);
                        self.state = State::Idle;
                        events.push(if expected != self.sum {
                            Event::BadChecksum
                        } else if notification {
                            Event::Notification(body)
                        } else {
                            Event::Packet(body)
                        });
                        self.sum = 0;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Frame a payload as `$payload#cc`, escaping `$`, `#`, `}` and `*`.
pub fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(b'$');
    let mut sum = 0_u8;
    for &byte in payload {
        if matches!(byte, b'$' | b'#' | b'}' | b'*') {
            out.push(b'}');
            sum = sum.wrapping_add(b'}');
            let escaped = byte ^ 0x20;
            out.push(escaped);
            sum = sum.wrapping_add(escaped);
        } else {
            out.push(byte);
            sum = sum.wrapping_add(byte);
        }
    }
    out.push(b'#');
    out.extend_from_slice(format!("{sum:02x}").as_bytes());
    out
}

/// Expand run-length encoding: `X*n` is X followed by n - 29 more copies of
/// X. The count byte must be printable (32..=126) and not `#` or `$`; the
/// result is at most [`MAX_PACKET`] bytes.
pub fn expand(raw: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if !raw.contains(&b'*') {
        return Ok(raw.to_vec());
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        let byte = raw[index];
        if byte == b'*' {
            let previous = *out
                .last()
                .ok_or_else(|| fault("run-length marker with nothing to repeat"))?;
            let count = *raw
                .get(index + 1)
                .ok_or_else(|| fault("run-length marker without a count"))?;
            if !(32..=126).contains(&count) || count == b'#' || count == b'$' {
                return Err(fault(format!(
                    "invalid run-length count byte 0x{count:02x}"
                )));
            }
            let repeat = usize::from(count - 29);
            if out.len() + repeat > MAX_PACKET {
                return Err(fault(format!(
                    "run-length expansion exceeds {MAX_PACKET} bytes"
                )));
            }
            out.extend(std::iter::repeat_n(previous, repeat));
            index += 2;
        } else {
            if out.len() >= MAX_PACKET {
                return Err(fault(format!("packet exceeds {MAX_PACKET} bytes")));
            }
            out.push(byte);
            index += 1;
        }
    }
    Ok(out)
}

/// Undo the binary escape (`}` then the byte XOR 0x20) of binary replies.
pub fn unescape(data: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::with_capacity(data.len());
    let mut bytes = data.iter();
    while let Some(&byte) = bytes.next() {
        if byte == b'}' {
            let next = bytes
                .next()
                .ok_or_else(|| fault("escape character at the end of binary data"))?;
            out.push(next ^ 0x20);
        } else {
            out.push(byte);
        }
    }
    Ok(out)
}

/// Hex text to bytes; `xx` (a register the server cannot read) is `None`.
pub fn hex_bytes(text: &[u8]) -> Result<Vec<Option<u8>>, ProtocolError> {
    if text.len() % 2 != 0 {
        return Err(fault("hex data has an odd number of digits"));
    }
    text.chunks_exact(2)
        .map(|pair| match pair {
            [b'x', b'x'] | [b'X', b'X'] => Ok(None),
            [high, low] => match (hex_value(*high), hex_value(*low)) {
                (Some(high), Some(low)) => Ok(Some((high << 4) | low)),
                _ => Err(fault(format!(
                    "invalid hex digits {:?}",
                    String::from_utf8_lossy(pair)
                ))),
            },
            _ => unreachable!("chunks_exact(2)"),
        })
        .collect()
}

/// Hex text to bytes, every byte known.
pub fn hex_known(text: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    hex_bytes(text)?
        .into_iter()
        .map(|byte| byte.ok_or_else(|| fault("unavailable bytes (xx) in data")))
        .collect()
}

/// A hexadecimal number of at most 16 digits.
pub fn hex_number(text: &[u8]) -> Result<u64, ProtocolError> {
    if text.is_empty() || text.len() > 16 {
        return Err(fault(format!(
            "hex number of {} digits (1 to 16 expected)",
            text.len()
        )));
    }
    text.iter().try_fold(0_u64, |value, &byte| {
        hex_value(byte)
            .map(|digit| (value << 4) | u64::from(digit))
            .ok_or_else(|| {
                fault(format!(
                    "invalid hex number {:?}",
                    String::from_utf8_lossy(text)
                ))
            })
    })
}

/// Lower-case hex of bytes.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// What an error reply says: `Exx` or `E.text`. `None` for other replies.
pub fn error_reply(payload: &[u8]) -> Option<String> {
    let rest = payload.strip_prefix(b"E")?;
    if rest.len() == 2 && rest.iter().all(|byte| hex_value(*byte).is_some()) {
        return Some(format!("error {}", String::from_utf8_lossy(rest)));
    }
    rest.strip_prefix(b".").map(|text| {
        format!(
            "error: {}",
            String::from_utf8_lossy(&text[..text.len().min(256)])
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(bytes: &[u8]) -> Result<Vec<Event>, ProtocolError> {
        let mut framer = Framer::default();
        let mut events = Vec::new();
        framer.feed(bytes, &mut events)?;
        Ok(events)
    }

    #[test]
    fn frames_and_parses_round_trip() {
        let framed = frame(b"m1000,4");
        assert_eq!(framed, b"$m1000,4#8e".to_vec());
        assert_eq!(
            parse(&framed).unwrap(),
            vec![Event::Packet(b"m1000,4".to_vec())]
        );
        let escaped = frame(b"a$b#c}d*");
        let events = parse(&escaped).unwrap();
        let Event::Packet(body) = &events[0] else {
            panic!("{events:?}")
        };
        assert_eq!(unescape(body).unwrap(), b"a$b#c}d*");
    }

    #[test]
    fn acks_noise_and_checksums() {
        let events = parse(b"+-junk$OK#9a+$OK#00").unwrap();
        assert_eq!(
            events,
            vec![
                Event::Ack,
                Event::Nack,
                Event::Packet(b"OK".to_vec()),
                Event::Ack,
                Event::BadChecksum
            ]
        );
        // A non-hex checksum digit is a damaged packet, not a crash.
        assert_eq!(parse(b"$OK#zz").unwrap()[0], Event::BadChecksum);
        assert_eq!(parse(b"%Stop:T05#aa").unwrap().len(), 1);
    }

    #[test]
    fn packet_split_across_reads() {
        let mut framer = Framer::default();
        let mut events = Vec::new();
        for byte in frame(b"T05thread:01;") {
            framer.feed(&[byte], &mut events).unwrap();
        }
        assert_eq!(events, vec![Event::Packet(b"T05thread:01;".to_vec())]);
    }

    #[test]
    fn hostile_lengths_are_bounded() {
        let mut huge = vec![b'$'];
        huge.extend(std::iter::repeat_n(b'a', MAX_PACKET + 1));
        assert!(parse(&huge).is_err());
        let noise = vec![b'z'; MAX_NOISE + 1];
        assert!(parse(&noise).is_err());
        // After an error the framer is idle again and parses the next packet.
        let mut framer = Framer::default();
        let mut events = Vec::new();
        assert!(framer.feed(&huge, &mut events).is_err());
        framer.feed(&frame(b"OK"), &mut events).unwrap();
        assert_eq!(events, vec![Event::Packet(b"OK".to_vec())]);
    }

    #[test]
    fn run_length_encoding() {
        assert_eq!(expand(b"0* ").unwrap(), b"0000");
        assert_eq!(expand(b"ab*\"c").unwrap(), b"abbbbbbc");
        assert!(expand(b"*!").is_err());
        assert!(expand(b"a*").is_err());
        assert!(expand(b"a*\x7f").is_err());
        assert!(expand(b"a*#").is_err());
        // A bomb of repeated maximum counts stops at the bound.
        let mut bomb = b"a".to_vec();
        for _ in 0..20_000 {
            bomb.extend_from_slice(b"*~");
        }
        assert!(expand(&bomb).is_err());
    }

    #[test]
    fn hex_helpers() {
        assert_eq!(
            hex_bytes(b"00ffxx").unwrap(),
            vec![Some(0), Some(255), None]
        );
        assert!(hex_bytes(b"0").is_err());
        assert!(hex_bytes(b"0g").is_err());
        assert!(hex_known(b"xx").is_err());
        assert_eq!(hex_number(b"7fffffffe000").unwrap(), 0x7fff_ffff_e000);
        assert!(hex_number(b"").is_err());
        assert!(hex_number(b"11112222333344445").is_err());
        assert_eq!(to_hex(&[0, 0xab]), "00ab");
        assert_eq!(error_reply(b"E01").as_deref(), Some("error 01"));
        assert_eq!(error_reply(b"E.no").as_deref(), Some("error: no"));
        assert_eq!(error_reply(b"OK"), None);
        assert!(unescape(b"ab}").is_err());
    }
}

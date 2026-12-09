//! Deterministic mutation engine. Every input is a pure function of the
//! seed list and the `Rng` state, so `(target, seed, iteration)` names an
//! input exactly.

/// splitmix64: small, seedable, and good enough for mutation choices.
#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn for_case(seed: u64, target: &str, iteration: u64) -> Self {
        let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
        for byte in target.bytes() {
            state = (state ^ byte as u64).wrapping_mul(0x0000_0100_0000_01b3);
        }
        let mut rng = Rng(state ^ iteration.wrapping_mul(0xd6e8_feb8_6659_fd93));
        rng.next();
        rng
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `0..bound`; 0 when `bound` is 0.
    pub fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() % bound as u64) as usize
        }
    }

    pub fn chance(&mut self, percent: u32) -> bool {
        self.next() % 100 < percent as u64
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// A fixed-width integer the format gives a meaning to.
#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub offset: usize,
    pub width: usize,
    pub big_endian: bool,
}

/// A table of equal-size records (section headers, program headers, ...).
#[derive(Clone, Copy, Debug)]
pub struct Table {
    pub offset: usize,
    pub entry: usize,
    pub count: usize,
}

/// A metadata range: `unit` 1 for byte streams (LEB128, DWARF, tries),
/// 4 or 8 for word tables.
#[derive(Clone, Copy, Debug)]
pub struct Region {
    pub offset: usize,
    pub len: usize,
    pub unit: usize,
    pub big_endian: bool,
}

#[derive(Clone, Default)]
pub struct Seed {
    pub name: String,
    pub bytes: Vec<u8>,
    pub fields: Vec<Field>,
    pub cuts: Vec<usize>,
    pub tables: Vec<Table>,
    pub regions: Vec<Region>,
    /// Mutate as text (tokens, nesting) instead of as binary structure.
    pub text: bool,
}

impl Seed {
    pub fn new(name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Seed {
            name: name.into(),
            bytes,
            ..Seed::default()
        }
    }

    pub fn text(name: impl Into<String>, text: &str) -> Self {
        Seed {
            name: name.into(),
            bytes: text.as_bytes().to_vec(),
            text: true,
            ..Seed::default()
        }
    }
}

fn write(bytes: &mut [u8], field: Field, value: u64) {
    let Some(slot) = bytes.get_mut(field.offset..field.offset.saturating_add(field.width)) else {
        return;
    };
    for (index, byte) in slot.iter_mut().enumerate() {
        let shift = if field.big_endian {
            field.width - 1 - index
        } else {
            index
        };
        *byte = (value >> (8 * shift.min(7))) as u8;
        if shift > 7 {
            *byte = 0;
        }
    }
}

fn read(bytes: &[u8], field: Field) -> u64 {
    let Some(slot) = bytes.get(field.offset..field.offset.saturating_add(field.width)) else {
        return 0;
    };
    let mut value = 0u64;
    for (index, byte) in slot.iter().enumerate().take(8) {
        let shift = if field.big_endian {
            field.width.min(8) - 1 - index
        } else {
            index
        };
        value |= (*byte as u64) << (8 * shift);
    }
    value
}

/// Values that sit on the edges parsers get wrong.
fn interesting(rng: &mut Rng, width: usize, len: usize, own_offset: usize) -> u64 {
    let len = len as u64;
    let table: [u64; 30] = [
        0,
        1,
        2,
        0x7f,
        0x80,
        0xff,
        0x7fff,
        0x8000,
        0xffff,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0xffff_fffe,
        0xffff_fff0,
        0x7fff_ffff_ffff_ffff,
        0x8000_0000_0000_0000,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_fff8,
        0x7fff_ffff_ffff_fff8,
        1 << 62,
        len,
        len.wrapping_sub(1),
        len.wrapping_add(1),
        len / 2,
        len.wrapping_sub(4),
        len.wrapping_sub(8),
        own_offset as u64,
        (own_offset as u64).wrapping_sub(rng.next() % 64),
        0xe000_0000,
        0x1_0000,
    ];
    let value = *rng.pick(&table);
    match width {
        1 => value & 0xff,
        2 => value & 0xffff,
        4 => value & 0xffff_ffff,
        _ => value,
    }
}

fn clamp_len(bytes: &mut Vec<u8>) {
    const MAX: usize = 6 << 20;
    bytes.truncate(MAX);
}

fn copy_within(bytes: &mut [u8], from: usize, to: usize, len: usize) {
    if from.saturating_add(len) <= bytes.len() && to.saturating_add(len) <= bytes.len() {
        bytes.copy_within(from..from + len, to);
    }
}

fn uleb_huge(rng: &mut Rng) -> Vec<u8> {
    match rng.below(5) {
        0 => vec![0xff, 0xff, 0xff, 0xff, 0x0f],
        1 => vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
        2 => vec![0x80; 16],
        3 => vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        _ => vec![
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f,
        ],
    }
}

fn mutate_binary(seed: &Seed, bytes: &mut Vec<u8>, seeds: &[Seed], rng: &mut Rng) {
    let len = bytes.len();
    if len == 0 {
        bytes.extend_from_slice(&rng.next().to_le_bytes());
        return;
    }
    // Structure the seed annotated is only valid while lengths are unchanged;
    // offsets are bounds-checked on every use, so a stale one is harmless.
    let has_fields = !seed.fields.is_empty();
    let has_tables = !seed.tables.is_empty();
    let has_regions = !seed.regions.is_empty();
    let choice = rng.below(100);
    match choice {
        0..=27 if has_fields => {
            let field = *rng.pick(&seed.fields);
            let value = interesting(rng, field.width, len, field.offset);
            write(bytes, field, value);
        }
        28..=35 if has_fields => {
            let field = *rng.pick(&seed.fields);
            let delta = (rng.below(33) as i64 - 16) as u64;
            let value = read(bytes, field).wrapping_add(delta);
            write(bytes, field, value);
        }
        36..=40 if has_fields => {
            // One field takes another's value: aliasing offsets and sizes.
            let to = *rng.pick(&seed.fields);
            let from = *rng.pick(&seed.fields);
            let value = read(bytes, from);
            write(bytes, to, value);
        }
        41..=50 if has_tables => {
            let table = *rng.pick(&seed.tables);
            if table.count == 0 || table.entry == 0 {
                return;
            }
            let a = table.offset + table.entry * rng.below(table.count);
            let b = table.offset + table.entry * rng.below(table.count);
            match rng.below(4) {
                // Duplicate one record over another: overlapping sections.
                0 | 1 => copy_within(bytes, a, b, table.entry),
                2 => {
                    if let Some(slot) = bytes.get_mut(a..a + table.entry) {
                        slot.fill(if rng.chance(50) { 0 } else { 0xff });
                    }
                }
                _ => {
                    // Every record becomes the same record.
                    for index in 0..table.count.min(4096) {
                        copy_within(bytes, a, table.offset + table.entry * index, table.entry);
                    }
                }
            }
        }
        51..=68 if has_regions => {
            let region = *rng.pick(&seed.regions);
            if region.len == 0 {
                return;
            }
            if region.unit <= 1 {
                let at = region.offset + rng.below(region.len);
                match rng.below(6) {
                    0..=2 => {
                        if let Some(byte) = bytes.get_mut(at) {
                            *byte = *rng.pick(&[0, 1, 2, 0x7f, 0x80, 0xff, 0x16, 0x21, 0x10]);
                        }
                    }
                    3 => {
                        let leb = uleb_huge(rng);
                        if at <= bytes.len() {
                            if rng.chance(50) {
                                bytes.splice(at..at, leb);
                            } else {
                                for (index, byte) in leb.into_iter().enumerate() {
                                    if let Some(slot) = bytes.get_mut(at + index) {
                                        *slot = byte;
                                    }
                                }
                            }
                        }
                    }
                    4 => {
                        // A back-reference to the start of the stream.
                        let width = *rng.pick(&[1usize, 2, 4]);
                        let field = Field {
                            offset: at,
                            width,
                            big_endian: region.big_endian,
                        };
                        let value = rng.below(16) as u64;
                        write(bytes, field, value);
                    }
                    _ => {
                        let from = region.offset + rng.below(region.len);
                        let span = 1 + rng.below(64.min(region.len));
                        copy_within(bytes, from, at, span);
                    }
                }
            } else {
                let slots = region.len / region.unit;
                if slots == 0 {
                    return;
                }
                let slot = rng.below(slots);
                let field = Field {
                    offset: region.offset + slot * region.unit,
                    width: region.unit,
                    big_endian: region.big_endian,
                };
                let value = match rng.below(6) {
                    0..=2 => interesting(rng, field.width, len, field.offset),
                    // Self-referential: the slot's own position in its table.
                    3 => (slot * region.unit) as u64,
                    4 => read(bytes, field).wrapping_add((rng.below(17) as i64 - 8) as u64),
                    _ => {
                        let other = Field {
                            offset: region.offset + rng.below(slots) * region.unit,
                            ..field
                        };
                        read(bytes, other)
                    }
                };
                write(bytes, field, value);
            }
        }
        69..=75 => {
            let cut = if !seed.cuts.is_empty() && rng.chance(70) {
                let cut = *rng.pick(&seed.cuts);
                match rng.below(3) {
                    0 => cut,
                    1 => cut.saturating_sub(1),
                    _ => cut + 1,
                }
            } else {
                rng.below(len)
            };
            bytes.truncate(cut.min(len));
        }
        76..=82 => {
            let a = rng.below(len);
            let b = rng.below(len);
            let span = 1 + rng.below(1 + (len - a.max(b)).min(4096));
            match rng.below(4) {
                0 => copy_within(bytes, a, b, span),
                1 => {
                    bytes.drain(a..(a + span).min(len));
                }
                2 => {
                    let chunk = bytes[a..(a + span).min(len)].to_vec();
                    let times = 1 + rng.below(8);
                    let mut insert = Vec::new();
                    for _ in 0..times {
                        insert.extend_from_slice(&chunk);
                    }
                    bytes.splice(b..b, insert);
                }
                _ => {
                    let fill = *rng.pick(&[0u8, 0xff, 0x41, 0x80]);
                    let end = (a + span).min(len);
                    bytes[a..end].fill(fill);
                }
            }
        }
        83..=88 if seeds.len() > 1 => {
            // Splice: the head of this input onto the tail of another seed,
            // or another seed's header over this one.
            let other = rng.pick(seeds);
            if other.bytes.is_empty() {
                return;
            }
            let head = if !other.cuts.is_empty() && rng.chance(60) {
                (*rng.pick(&other.cuts)).min(other.bytes.len())
            } else {
                rng.below(other.bytes.len().min(4096)) + 1
            }
            .min(other.bytes.len());
            if rng.chance(50) {
                let end = head.min(bytes.len());
                bytes[..end].copy_from_slice(&other.bytes[..end]);
            } else {
                let at = rng.below(len);
                bytes.truncate(at);
                bytes.extend_from_slice(&other.bytes[head.min(other.bytes.len() - 1)..]);
            }
        }
        89..=93 => {
            // An aligned word anywhere, weighted toward the first 4 KiB.
            let width = *rng.pick(&[2usize, 4, 4, 8]);
            let scope = if rng.chance(60) { len.min(4096) } else { len };
            let offset = rng.below(scope) / width * width;
            let field = Field {
                offset,
                width,
                big_endian: rng.chance(15),
            };
            let value = interesting(rng, width, len, offset);
            write(bytes, field, value);
        }
        _ => {
            let at = rng.below(len);
            if rng.chance(50) {
                bytes[at] ^= 1 << rng.below(8);
            } else {
                bytes[at] = rng.next() as u8;
            }
        }
    }
}

const TEXT_TOKENS: &[&str] = &[
    "<",
    ">",
    "</",
    "/>",
    "\"",
    "'",
    "&",
    "&amp;",
    "&#x41;",
    "&#99999999;",
    "<![CDATA[",
    "]]>",
    "<!--",
    "-->",
    "<?xml",
    "?>",
    "<!DOCTYPE a [<!ENTITY b \"bb\">]>",
    "0x",
    "0",
    "-1",
    "ffffffffffffffff",
    "18446744073709551615",
    "9223372036854775808",
    "4294967296",
    ",",
    ";",
    "\n",
    "\t",
    "(",
    ")",
    "[",
    "]",
    "{",
    "}",
    "*",
    "::",
    "@",
    "?",
    "$",
    "_Z",
    "N",
    "E",
    "I",
    "S_",
    "T_",
    "Sa",
    "Sg",
    "y",
    "G",
    "_",
    "P",
    "K",
    "R",
    "F",
    "v",
    "?$",
    "@@",
    "^",
    "struct ",
    "union ",
    "\\",
    "\0",
    "\u{feff}",
    "%s",
    "A",
    "L",
    "D",
    "U",
    "St",
    "Dp",
    "sr",
    "cl",
    "X",
    "J",
    "$s",
    "_T",
    "_R",
    "B",
    "C",
    "Nv",
    "Nt",
    "u",
    "p",
    "M",
    "O",
    "Dn",
    "Do",
    "fL",
    "fp",
    "il",
    "tl",
];

/// The most one text mutation adds. Inputs are clamped after each round,
/// but an insertion is built before the clamp.
const MAX_INSERT: usize = 1 << 20;

fn mutate_text(bytes: &mut Vec<u8>, seeds: &[Seed], rng: &mut Rng) {
    let len = bytes.len();
    if len == 0 {
        bytes.extend_from_slice(rng.pick(TEXT_TOKENS).as_bytes());
        return;
    }
    match rng.below(12) {
        0 | 1 => {
            // Repeat a short run many times: deep nesting.
            let at = rng.below(len);
            let span = 1 + rng.below(8.min(len - at));
            let times = match rng.below(4) {
                0 => 1 + rng.below(8),
                1 => 64 + rng.below(512),
                2 => 2_000 + rng.below(20_000),
                _ => 100_000,
            };
            let chunk = bytes[at..at + span].to_vec();
            let times = times.min(MAX_INSERT / chunk.len().max(1)).max(1);
            let mut insert = Vec::with_capacity(chunk.len() * times);
            for _ in 0..times {
                insert.extend_from_slice(&chunk);
            }
            bytes.splice(at..at, insert);
        }
        2 | 3 => {
            let token = *rng.pick(TEXT_TOKENS);
            let at = rng.below(len + 1);
            let times = match rng.below(5) {
                0..=2 => 1,
                3 => 300 + rng.below(3_000),
                _ => 50_000,
            };
            let insert = token.repeat(times.min(MAX_INSERT / token.len().max(1)).max(1));
            bytes.splice(at..at, insert.into_bytes());
        }
        4 => {
            // Replace a run of digits with an edge number.
            if let Some(start) = (0..len)
                .cycle()
                .skip(rng.below(len))
                .take(len)
                .find(|&index| bytes[index].is_ascii_digit())
            {
                let mut end = start;
                while end < len && bytes[end].is_ascii_hexdigit() {
                    end += 1;
                }
                let number = *rng.pick(&[
                    "0",
                    "1",
                    "-1",
                    "4294967295",
                    "4294967296",
                    "18446744073709551615",
                    "18446744073709551616",
                    "ffffffffffffffff",
                    "7fffffffffffffff",
                    "99999999999999999999999999",
                    "2147483648",
                ]);
                bytes.splice(start..end, number.bytes());
            }
        }
        5 => {
            // Duplicate a line.
            let at = rng.below(len);
            let start = bytes[..at]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(0, |p| p + 1);
            let end = bytes[at..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(len, |p| at + p + 1);
            let line = bytes[start..end].to_vec();
            let times = if rng.chance(10) {
                5_000
            } else {
                1 + rng.below(4)
            };
            // A "line" may be the whole input: bound what is inserted.
            let times = times.min(MAX_INSERT / line.len().max(1)).max(1);
            let mut insert = Vec::new();
            for _ in 0..times {
                insert.extend_from_slice(&line);
            }
            bytes.splice(end..end, insert);
        }
        6 => {
            let a = rng.below(len);
            let span = 1 + rng.below((len - a).min(64));
            bytes.drain(a..a + span);
        }
        7 => {
            bytes.truncate(rng.below(len));
        }
        8 if seeds.len() > 1 => {
            let other = &rng.pick(seeds).bytes;
            if !other.is_empty() {
                let from = rng.below(other.len());
                let span = 1 + rng.below((other.len() - from).min(256));
                let at = rng.below(len + 1);
                bytes.splice(at..at, other[from..from + span].iter().copied());
            }
        }
        9 => {
            // Nest: wrap the tail in N openers and closers.
            let (open, close) = *rng.pick(&[
                ("(", ")"),
                ("[", "]"),
                ("{", "}"),
                ("<a>", "</a>"),
                ("<", ">"),
                ("N", "E"),
                ("I", "E"),
                ("P", ""),
                ("^", ""),
                ("{?=", "}"),
                ("Sa", ""),
                ("?$A@", "@"),
                ("X", "E"),
                ("Dp", ""),
                ("cl", "E"),
            ]);
            let depth = *rng.pick(&[4usize, 40, 300, 3_000, 30_000, 200_000]);
            let depth = depth.min(MAX_INSERT / open.len().max(1));
            let at = rng.below(len + 1);
            bytes.splice(at..at, open.repeat(depth).into_bytes());
            if rng.chance(60) {
                bytes.extend_from_slice(close.repeat(depth).as_bytes());
            }
        }
        _ => {
            let at = rng.below(len);
            bytes[at] = match rng.below(4) {
                0 => bytes[at] ^ (1 << rng.below(8)),
                1 => b'0' + rng.below(10) as u8,
                2 => rng.next() as u8,
                _ => *rng.pick(b"<>&\"'()[]{}@?$_*,;\n\0"),
            };
        }
    }
}

/// Produce one input. Returns the index of the seed it was derived from.
pub fn generate(seeds: &[Seed], rng: &mut Rng) -> (usize, Vec<u8>) {
    let index = rng.below(seeds.len());
    let seed = &seeds[index];
    let mut bytes = seed.bytes.clone();
    let rounds = match rng.below(100) {
        0..=49 => 1,
        50..=79 => 2 + rng.below(2),
        _ => 4 + rng.below(6),
    };
    for _ in 0..rounds {
        if seed.text {
            mutate_text(&mut bytes, seeds, rng);
        } else {
            mutate_binary(seed, &mut bytes, seeds, rng);
        }
        clamp_len(&mut bytes);
    }
    (index, bytes)
}

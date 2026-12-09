//! A tiny thin 64-bit Mach-O writer for the Objective-C and Swift metadata
//! tests. Layouts are `<mach-o/loader.h>`: a `mach_header_64`, one
//! `LC_SEGMENT_64` per segment with its `section_64` rows. File offsets
//! equal VM offsets from the image base, so the file is the VM image.
#![allow(dead_code)]

pub const BASE: u64 = 0x1_0000_0000;
pub const IMAGE_SIZE: u64 = 0x10000;
pub const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
pub const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
pub const S_CSTRING_LITERALS: u32 = 0x2;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;

pub struct Section {
    pub segment: &'static str,
    pub name: &'static str,
    pub address: u64,
    pub size: u64,
    pub flags: u32,
}

pub struct MachO {
    pub cputype: u32,
    pub image: Vec<u8>,
    pub sections: Vec<Section>,
    /// Extra raw load commands appended after the segments.
    pub extra_commands: Vec<Vec<u8>>,
}

/// Segment ranges (VM offsets from BASE): __TEXT 0..0x4000,
/// __DATA_CONST 0x4000..0x8000, __DATA 0x8000..0x10000.
const SEGMENTS: [(&str, u64, u64, u32); 3] = [
    ("__TEXT", 0, 0x4000, 5),
    ("__DATA_CONST", 0x4000, 0x4000, 3),
    ("__DATA", 0x8000, 0x8000, 3),
];

impl MachO {
    pub fn new(cputype: u32) -> Self {
        Self {
            cputype,
            image: vec![0; IMAGE_SIZE as usize],
            sections: Vec::new(),
            extra_commands: Vec::new(),
        }
    }

    pub fn section(
        &mut self,
        segment: &'static str,
        name: &'static str,
        offset: u64,
        size: u64,
        flags: u32,
    ) -> u64 {
        let address = BASE + offset;
        self.sections.push(Section {
            segment,
            name,
            address,
            size,
            flags,
        });
        address
    }

    fn at(&mut self, address: u64, length: usize) -> &mut [u8] {
        let start = (address - BASE) as usize;
        &mut self.image[start..start + length]
    }

    pub fn u16(&mut self, address: u64, value: u16) {
        self.at(address, 2).copy_from_slice(&value.to_le_bytes());
    }

    pub fn u32(&mut self, address: u64, value: u32) {
        self.at(address, 4).copy_from_slice(&value.to_le_bytes());
    }

    pub fn i32(&mut self, address: u64, value: i32) {
        self.at(address, 4).copy_from_slice(&value.to_le_bytes());
    }

    pub fn u64(&mut self, address: u64, value: u64) {
        self.at(address, 8).copy_from_slice(&value.to_le_bytes());
    }

    pub fn bytes(&mut self, address: u64, value: &[u8]) {
        self.at(address, value.len()).copy_from_slice(value);
    }

    /// A NUL-terminated string.
    pub fn string(&mut self, address: u64, value: &str) -> u64 {
        self.bytes(address, value.as_bytes());
        self.image[(address - BASE) as usize + value.len()] = 0;
        address
    }

    /// A 32-bit self-relative offset at `field` to `target`.
    pub fn rel(&mut self, field: u64, target: u64) {
        self.i32(field, (target as i64 - field as i64) as i32);
    }

    pub fn finish(&self) -> Vec<u8> {
        let mut commands = Vec::new();
        let mut ncmds = 0_u32;
        for (name, offset, size, prot) in SEGMENTS {
            let sections: Vec<&Section> =
                self.sections.iter().filter(|s| s.segment == name).collect();
            let mut command = Vec::new();
            command.extend_from_slice(&0x19_u32.to_le_bytes());
            command.extend_from_slice(&((72 + 80 * sections.len()) as u32).to_le_bytes());
            command.extend_from_slice(&fixed(name));
            command.extend_from_slice(&(BASE + offset).to_le_bytes());
            command.extend_from_slice(&size.to_le_bytes());
            command.extend_from_slice(&offset.to_le_bytes());
            command.extend_from_slice(&size.to_le_bytes());
            command.extend_from_slice(&prot.to_le_bytes());
            command.extend_from_slice(&prot.to_le_bytes());
            command.extend_from_slice(&(sections.len() as u32).to_le_bytes());
            command.extend_from_slice(&0_u32.to_le_bytes());
            for section in sections {
                command.extend_from_slice(&fixed(section.name));
                command.extend_from_slice(&fixed(section.segment));
                command.extend_from_slice(&section.address.to_le_bytes());
                command.extend_from_slice(&section.size.to_le_bytes());
                command.extend_from_slice(&((section.address - BASE) as u32).to_le_bytes());
                command.extend_from_slice(&[0; 12]);
                command.extend_from_slice(&section.flags.to_le_bytes());
                command.extend_from_slice(&[0; 12]);
            }
            commands.extend_from_slice(&command);
            ncmds += 1;
        }
        for extra in &self.extra_commands {
            commands.extend_from_slice(extra);
            ncmds += 1;
        }
        let mut file = self.image.clone();
        let mut header = Vec::new();
        header.extend_from_slice(&0xfeed_facf_u32.to_le_bytes());
        header.extend_from_slice(&self.cputype.to_le_bytes());
        header.extend_from_slice(&0_u32.to_le_bytes());
        header.extend_from_slice(&6_u32.to_le_bytes()); // MH_DYLIB
        header.extend_from_slice(&ncmds.to_le_bytes());
        header.extend_from_slice(&(commands.len() as u32).to_le_bytes());
        header.extend_from_slice(&0_u32.to_le_bytes());
        header.extend_from_slice(&0_u32.to_le_bytes());
        header.extend_from_slice(&commands);
        assert!(
            header.len() < 0x1000,
            "load commands overlap the first section"
        );
        file[..header.len()].copy_from_slice(&header);
        file
    }
}

fn fixed(name: &str) -> [u8; 16] {
    let mut out = [0; 16];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

/// `adrp xd, target_page` at `pc`.
pub fn adrp(pc: u64, target: u64, rd: u32) -> u32 {
    let delta = ((target & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
    let immlo = (delta & 3) as u32;
    let immhi = ((delta >> 2) & 0x7_ffff) as u32;
    0x9000_0000 | (immlo << 29) | (immhi << 5) | rd
}

/// `ldr xt, [xn, #offset]` (64-bit, scaled unsigned offset).
pub fn ldr64(rt: u32, rn: u32, offset: u64) -> u32 {
    0xf940_0000 | (((offset / 8) as u32) << 10) | (rn << 5) | rt
}

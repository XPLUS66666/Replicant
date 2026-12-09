//! Opcode numbers and field shapes transcribed from IBM SPU ISA v1.2.
//! Each key is interpreted at its documented prefix width. Reserved bits
//! outside the prefix must be zero before an instruction qualifies.

use super::{Opcode, Operands};

const fn opcode(prefix: u32) -> Option<Opcode> {
    use Operands::*;

    let (name, operands, reserved) = match prefix >> 7 {
        0x8 => ("selb", RtRaRbRc, 0x000000),
        0xb => ("shufb", RtRaRbRc, 0x000000),
        0xc => ("mpya", RtRaRbRc, 0x000000),
        0xd => ("fnms", RtRaRbRc, 0x000000),
        0xe => ("fma", RtRaRbRc, 0x000000),
        0xf => ("fms", RtRaRbRc, 0x000000),
        _ => ("", NoOperands, 0),
    };
    if !name.is_empty() {
        return Some(Opcode {
            name,
            operands,
            reserved,
        });
    }

    let (name, operands, reserved) = match prefix >> 4 {
        0x08 => ("hbra", HintAbsolute, 0x000000),
        0x09 => ("hbrr", HintRelative, 0x000000),
        0x21 => ("ila", Unsigned18, 0x000000),
        _ => ("", NoOperands, 0),
    };
    if !name.is_empty() {
        return Some(Opcode {
            name,
            operands,
            reserved,
        });
    }

    let (name, operands, reserved) = match prefix >> 3 {
        0x04 => ("ori", Signed10, 0x000000),
        0x05 => ("orhi", Signed10, 0x000000),
        0x06 => ("orbi", Signed10, 0x000000),
        0x0c => ("sfi", Signed10, 0x000000),
        0x0d => ("sfhi", Signed10, 0x000000),
        0x14 => ("andi", Signed10, 0x000000),
        0x15 => ("andhi", Signed10, 0x000000),
        0x16 => ("andbi", Signed10, 0x000000),
        0x1c => ("ai", Signed10, 0x000000),
        0x1d => ("ahi", Signed10, 0x000000),
        0x24 => ("stqd", QuadDisplacement, 0x000000),
        0x34 => ("lqd", QuadDisplacement, 0x000000),
        0x44 => ("xori", Signed10, 0x000000),
        0x45 => ("xorhi", Signed10, 0x000000),
        0x46 => ("xorbi", Signed10, 0x000000),
        0x4c => ("cgti", Signed10, 0x000000),
        0x4d => ("cgthi", Signed10, 0x000000),
        0x4e => ("cgtbi", Signed10, 0x000000),
        0x4f => ("hgti", RaSigned10FalseRt, 0x000000),
        0x5c => ("clgti", Signed10, 0x000000),
        0x5d => ("clgthi", Signed10, 0x000000),
        0x5e => ("clgtbi", Signed10, 0x000000),
        0x5f => ("hlgti", RaSigned10FalseRt, 0x000000),
        0x74 => ("mpyi", Signed10, 0x000000),
        0x75 => ("mpyui", Signed10, 0x000000),
        0x7c => ("ceqi", Signed10, 0x000000),
        0x7d => ("ceqhi", Signed10, 0x000000),
        0x7e => ("ceqbi", Signed10, 0x000000),
        0x7f => ("heqi", RaSigned10FalseRt, 0x000000),
        _ => ("", NoOperands, 0),
    };
    if !name.is_empty() {
        return Some(Opcode {
            name,
            operands,
            reserved,
        });
    }

    let (name, operands, reserved) = match prefix >> 2 {
        0x040 => ("brz", BranchConditional, 0x000000),
        0x041 => ("stqa", QuadAbsolute, 0x000000),
        0x042 => ("brnz", BranchConditional, 0x000000),
        0x044 => ("brhz", BranchConditional, 0x000000),
        0x046 => ("brhnz", BranchConditional, 0x000000),
        0x047 => ("stqr", QuadRelative, 0x000000),
        0x060 => ("bra", BranchAbsolute, 0x00007f),
        0x061 => ("lqa", QuadAbsolute, 0x000000),
        0x062 => ("brasl", BranchLinkAbsolute, 0x000000),
        0x064 => ("br", BranchRelative, 0x00007f),
        0x065 => ("fsmbi", Unsigned16, 0x000000),
        0x066 => ("brsl", BranchLinkRelative, 0x000000),
        0x067 => ("lqr", QuadRelative, 0x000000),
        0x081 => ("il", Signed16, 0x000000),
        0x082 => ("ilhu", Unsigned16, 0x000000),
        0x083 => ("ilh", Unsigned16, 0x000000),
        0x0c1 => ("iohl", Unsigned16, 0x000000),
        _ => ("", NoOperands, 0),
    };
    if !name.is_empty() {
        return Some(Opcode {
            name,
            operands,
            reserved,
        });
    }

    let (name, operands, reserved) = match prefix >> 1 {
        0x1d8 => ("cflts", ScaleFromFloat, 0x000000),
        0x1d9 => ("cfltu", ScaleFromFloat, 0x000000),
        0x1da => ("csflt", ScaleToFloat, 0x000000),
        0x1db => ("cuflt", ScaleToFloat, 0x000000),
        _ => ("", NoOperands, 0),
    };
    if !name.is_empty() {
        return Some(Opcode {
            name,
            operands,
            reserved,
        });
    }

    let (name, operands, reserved) = match prefix {
        0x000 => ("stop", Stop, 0x1fc000),
        0x001 => ("lnop", NoOperands, 0x1fffff),
        0x002 => ("sync", Sync, 0x0fffff),
        0x003 => ("dsync", NoOperands, 0x1fffff),
        0x00c => ("mfspr", ReadSpecial, 0x1fc000),
        0x00d => ("rdch", ReadChannel, 0x1fc000),
        0x00f => ("rchcnt", ReadChannel, 0x1fc000),
        0x040 => ("sf", RtRaRb, 0x000000),
        0x041 => ("or", RtRaRb, 0x000000),
        0x042 => ("bg", RtRaRb, 0x000000),
        0x048 => ("sfh", RtRaRb, 0x000000),
        0x049 => ("nor", RtRaRb, 0x000000),
        0x053 => ("absdb", RtRaRb, 0x000000),
        0x058 => ("rot", RtRaRb, 0x000000),
        0x059 => ("rotm", RtRaRb, 0x000000),
        0x05a => ("rotma", RtRaRb, 0x000000),
        0x05b => ("shl", RtRaRb, 0x000000),
        0x05c => ("roth", RtRaRb, 0x000000),
        0x05d => ("rothm", RtRaRb, 0x000000),
        0x05e => ("rotmah", RtRaRb, 0x000000),
        0x05f => ("shlh", RtRaRb, 0x000000),
        0x078 => ("roti", Signed7, 0x000000),
        0x079 => ("rotmi", Signed7, 0x000000),
        0x07a => ("rotmai", Signed7, 0x000000),
        0x07b => ("shli", Signed7, 0x000000),
        0x07c => ("rothi", Signed7, 0x000000),
        0x07d => ("rothmi", Signed7, 0x000000),
        0x07e => ("rotmahi", Signed7, 0x000000),
        0x07f => ("shlhi", Signed7, 0x000000),
        0x0c0 => ("a", RtRaRb, 0x000000),
        0x0c1 => ("and", RtRaRb, 0x000000),
        0x0c2 => ("cg", RtRaRb, 0x000000),
        0x0c8 => ("ah", RtRaRb, 0x000000),
        0x0c9 => ("nand", RtRaRb, 0x000000),
        0x0d3 => ("avgb", RtRaRb, 0x000000),
        0x10c => ("mtspr", WriteSpecial, 0x1fc000),
        0x10d => ("wrch", WriteChannel, 0x1fc000),
        0x128 => ("biz", BranchConditionalRegister, 0x13c000),
        0x129 => ("binz", BranchConditionalRegister, 0x13c000),
        0x12a => ("bihz", BranchConditionalRegister, 0x13c000),
        0x12b => ("bihnz", BranchConditionalRegister, 0x13c000),
        0x140 => ("stopd", StopDependencies, 0x000000),
        0x144 => ("stqx", RtRaRb, 0x000000),
        0x1a8 => ("bi", BranchRegister, 0x13c07f),
        0x1a9 => ("bisl", BranchLinkRegister, 0x13c000),
        0x1aa => ("iret", InterruptReturn, 0x13c07f),
        0x1ab => ("bisled", BranchEventLinkRegister, 0x13c000),
        0x1ac => ("hbr", HintRegister, 0x0f0000),
        0x1b0 => ("gb", RtRa, 0x1fc000),
        0x1b1 => ("gbh", RtRa, 0x1fc000),
        0x1b2 => ("gbb", RtRa, 0x1fc000),
        0x1b4 => ("fsm", RtRa, 0x1fc000),
        0x1b5 => ("fsmh", RtRa, 0x1fc000),
        0x1b6 => ("fsmb", RtRa, 0x1fc000),
        0x1b8 => ("frest", RtRa, 0x1fc000),
        0x1b9 => ("frsqest", RtRa, 0x1fc000),
        0x1c4 => ("lqx", RtRaRb, 0x000000),
        0x1cc => ("rotqbybi", RtRaRb, 0x000000),
        0x1cd => ("rotqmbybi", RtRaRb, 0x000000),
        0x1cf => ("shlqbybi", RtRaRb, 0x000000),
        0x1d4 => ("cbx", RtRaRb, 0x000000),
        0x1d5 => ("chx", RtRaRb, 0x000000),
        0x1d6 => ("cwx", RtRaRb, 0x000000),
        0x1d7 => ("cdx", RtRaRb, 0x000000),
        0x1d8 => ("rotqbi", RtRaRb, 0x000000),
        0x1d9 => ("rotqmbi", RtRaRb, 0x000000),
        0x1db => ("shlqbi", RtRaRb, 0x000000),
        0x1dc => ("rotqby", RtRaRb, 0x000000),
        0x1dd => ("rotqmby", RtRaRb, 0x000000),
        0x1df => ("shlqby", RtRaRb, 0x000000),
        0x1f0 => ("orx", RtRa, 0x1fc000),
        0x1f4 => ("cbd", Displacement7, 0x000000),
        0x1f5 => ("chd", Displacement7, 0x000000),
        0x1f6 => ("cwd", Displacement7, 0x000000),
        0x1f7 => ("cdd", Displacement7, 0x000000),
        0x1f8 => ("rotqbii", Signed7, 0x000000),
        0x1f9 => ("rotqmbii", Signed7, 0x000000),
        0x1fb => ("shlqbii", Signed7, 0x000000),
        0x1fc => ("rotqbyi", Signed7, 0x000000),
        0x1fd => ("rotqmbyi", Signed7, 0x000000),
        0x1ff => ("shlqbyi", Signed7, 0x000000),
        0x201 => ("nop", Rt, 0x1fff80),
        0x240 => ("cgt", RtRaRb, 0x000000),
        0x241 => ("xor", RtRaRb, 0x000000),
        0x248 => ("cgth", RtRaRb, 0x000000),
        0x249 => ("eqv", RtRaRb, 0x000000),
        0x250 => ("cgtb", RtRaRb, 0x000000),
        0x253 => ("sumb", RtRaRb, 0x000000),
        0x258 => ("hgt", RaRbFalseRt, 0x000000),
        0x2a5 => ("clz", RtRa, 0x1fc000),
        0x2a6 => ("xswd", RtRa, 0x1fc000),
        0x2ae => ("xshw", RtRa, 0x1fc000),
        0x2b4 => ("cntb", RtRa, 0x1fc000),
        0x2b6 => ("xsbh", RtRa, 0x1fc000),
        0x2c0 => ("clgt", RtRaRb, 0x000000),
        0x2c1 => ("andc", RtRaRb, 0x000000),
        0x2c2 => ("fcgt", RtRaRb, 0x000000),
        0x2c3 => ("dfcgt", RtRaRb, 0x000000),
        0x2c4 => ("fa", RtRaRb, 0x000000),
        0x2c5 => ("fs", RtRaRb, 0x000000),
        0x2c6 => ("fm", RtRaRb, 0x000000),
        0x2c8 => ("clgth", RtRaRb, 0x000000),
        0x2c9 => ("orc", RtRaRb, 0x000000),
        0x2ca => ("fcmgt", RtRaRb, 0x000000),
        0x2cb => ("dfcmgt", RtRaRb, 0x000000),
        0x2cc => ("dfa", RtRaRb, 0x000000),
        0x2cd => ("dfs", RtRaRb, 0x000000),
        0x2ce => ("dfm", RtRaRb, 0x000000),
        0x2d0 => ("clgtb", RtRaRb, 0x000000),
        0x2d8 => ("hlgt", RaRbFalseRt, 0x000000),
        0x340 => ("addx", RtRaRb, 0x000000),
        0x341 => ("sfx", RtRaRb, 0x000000),
        0x342 => ("cgx", RtRaRb, 0x000000),
        0x343 => ("bgx", RtRaRb, 0x000000),
        0x346 => ("mpyhha", RtRaRb, 0x000000),
        0x34e => ("mpyhhau", RtRaRb, 0x000000),
        0x35c => ("dfma", RtRaRb, 0x000000),
        0x35d => ("dfms", RtRaRb, 0x000000),
        0x35e => ("dfnms", RtRaRb, 0x000000),
        0x35f => ("dfnma", RtRaRb, 0x000000),
        0x398 => ("fscrrd", Rt, 0x1fff80),
        0x3b8 => ("fesd", RtRa, 0x1fc000),
        0x3b9 => ("frds", RtRa, 0x1fc000),
        0x3ba => ("fscrwr", RaFalseRt, 0x1fc000),
        0x3bf => ("dftsv", Unsigned7, 0x000000),
        0x3c0 => ("ceq", RtRaRb, 0x000000),
        0x3c2 => ("fceq", RtRaRb, 0x000000),
        0x3c3 => ("dfceq", RtRaRb, 0x000000),
        0x3c4 => ("mpy", RtRaRb, 0x000000),
        0x3c5 => ("mpyh", RtRaRb, 0x000000),
        0x3c6 => ("mpyhh", RtRaRb, 0x000000),
        0x3c7 => ("mpys", RtRaRb, 0x000000),
        0x3c8 => ("ceqh", RtRaRb, 0x000000),
        0x3ca => ("fcmeq", RtRaRb, 0x000000),
        0x3cb => ("dfcmeq", RtRaRb, 0x000000),
        0x3cc => ("mpyu", RtRaRb, 0x000000),
        0x3ce => ("mpyhhu", RtRaRb, 0x000000),
        0x3d0 => ("ceqb", RtRaRb, 0x000000),
        0x3d4 => ("fi", RtRaRb, 0x000000),
        0x3d8 => ("heq", RaRbFalseRt, 0x000000),
        _ => return None,
    };
    Some(Opcode {
        name,
        operands,
        reserved,
    })
}

pub(super) const OPCODES: [Option<Opcode>; 2048] = {
    let mut result = [None; 2048];
    let mut prefix = 0;
    while prefix < result.len() {
        result[prefix] = opcode(prefix as u32);
        prefix += 1;
    }
    result
};

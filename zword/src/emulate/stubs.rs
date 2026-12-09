//! Built-in stubs for a short list of pure C library functions, run on
//! emulator memory. Their use is marked in every call row they answer.

use super::memory::{Access, HEAP_BASE, Memory, MemoryError, Region, RegionKind};

/// Bytes moved per step of a copy, so a copy never holds more than this.
const CHUNK: usize = 64 * 1024;
/// Bytes a scan (strlen, the compares) reads at once.
const SCAN_CHUNK: usize = 1024;
/// Longest string a built-in scans.
const MAX_SCAN: u64 = 64 * 1024 * 1024;
/// Bytes of emulator memory a built-in touches for one step of the run's
/// instruction budget. A built-in call is one call instruction to the
/// counter, so its work is charged apart: without that a single counted
/// instruction could read or write tens of megabytes. A real memcpy or
/// strlen moves 8 to 64 bytes an instruction.
pub(crate) const BYTES_PER_STEP: u64 = 64;
/// Gap between two heap blocks: an overrun faults.
const HEAP_GAP: u64 = 16;
/// Most blocks one run allocates.
const MAX_BLOCKS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Builtin {
    Memcpy,
    Memmove,
    Memset,
    Memcmp,
    Strlen,
    Strcmp,
    Strncmp,
    Strcpy,
    Malloc,
    Calloc,
    Free,
}

impl Builtin {
    pub(crate) const NAMES: [&'static str; 11] = [
        "memcpy", "memmove", "memset", "memcmp", "strlen", "strcmp", "strncmp", "strcpy", "malloc",
        "calloc", "free",
    ];

    pub(crate) fn name(self) -> &'static str {
        Self::NAMES[self as usize]
    }

    /// The built-in for a callee name: exact after [`normalize`].
    pub(crate) fn for_name(name: &str) -> Option<Self> {
        const ALL: [Builtin; 11] = [
            Builtin::Memcpy,
            Builtin::Memmove,
            Builtin::Memset,
            Builtin::Memcmp,
            Builtin::Strlen,
            Builtin::Strcmp,
            Builtin::Strncmp,
            Builtin::Strcpy,
            Builtin::Malloc,
            Builtin::Calloc,
            Builtin::Free,
        ];
        let name = normalize(name);
        ALL.into_iter().find(|builtin| builtin.name() == name)
    }

    pub(crate) fn arguments(self) -> usize {
        match self {
            Self::Malloc | Self::Free | Self::Strlen => 1,
            Self::Strcmp | Self::Strcpy | Self::Calloc => 2,
            _ => 3,
        }
    }

    /// Whether the result is a C `int` (the upper half of the return
    /// register is zero, as a 32-bit write leaves it).
    fn returns_int(self) -> bool {
        matches!(self, Self::Memcmp | Self::Strcmp | Self::Strncmp)
    }
}

/// A name as callers spell it, without import decoration: `__imp_`, one
/// Mach-O leading underscore, an ELF version or `@plt` suffix.
pub fn normalize(name: &str) -> &str {
    let name = name.strip_prefix("__imp_").unwrap_or(name);
    let name = name.split('@').next().unwrap_or(name);
    let name = name.strip_suffix(".plt").unwrap_or(name);
    if !Builtin::NAMES.contains(&name)
        && let Some(stripped) = name.strip_prefix('_')
    {
        return stripped;
    }
    name
}

/// The emulator heap: blocks are regions of their exact size, apart.
#[derive(Debug)]
pub(crate) struct Heap {
    pub limit: u64,
    next: u64,
    pub blocks: usize,
    pub exhausted: bool,
}

impl Heap {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            limit,
            next: HEAP_BASE,
            blocks: 0,
            exhausted: false,
        }
    }

    /// Allocate `size` zeroed bytes, or 0 when the heap's bound is reached.
    pub(crate) fn allocate(&mut self, memory: &mut Memory<'_>, size: u64) -> u64 {
        let size = size.max(1);
        let start = self.next.next_multiple_of(16);
        let Some(end) = start.checked_add(size) else {
            self.exhausted = true;
            return 0;
        };
        if end - HEAP_BASE > self.limit {
            self.exhausted = true;
            return 0;
        }
        self.blocks += 1;
        if memory
            .map(Region {
                start,
                end,
                writable: true,
                kind: RegionKind::Heap { block: self.blocks },
                freed: false,
            })
            .is_err()
        {
            self.exhausted = true;
            return 0;
        }
        self.next = end + HEAP_GAP;
        start
    }
}

/// Why a built-in could not complete.
#[derive(Debug)]
pub(crate) enum BuiltinError {
    Memory(MemoryError),
    /// free() of a pointer the heap did not hand out.
    BadFree(u64),
    Unterminated(u64),
    /// The work needs more steps than the run's instruction budget has left.
    Budget,
}

impl From<MemoryError> for BuiltinError {
    fn from(error: MemoryError) -> Self {
        Self::Memory(error)
    }
}

/// What one built-in call may still do: the bytes of emulator memory it may
/// touch (the instruction budget left, at [`BYTES_PER_STEP`]) and how many
/// it has touched.
struct Meter {
    allowance: u64,
    used: u64,
}

impl Meter {
    /// Whether `bytes` more may be touched. Depends only on the run so far,
    /// so a run stops for this at the same place every time.
    fn fits(&self, bytes: u64) -> Result<(), BuiltinError> {
        if bytes > self.allowance - self.used {
            return Err(BuiltinError::Budget);
        }
        Ok(())
    }

    /// Account `bytes` touched; also where a long call looks at the clock.
    fn take(&mut self, memory: &Memory<'_>, bytes: u64) -> Result<(), BuiltinError> {
        if self.fits(bytes).is_err() {
            self.used = self.allowance;
            return Err(BuiltinError::Budget);
        }
        self.used += bytes;
        if memory.deadline_passed() {
            return Err(BuiltinError::Memory(MemoryError::Deadline));
        }
        Ok(())
    }
}

/// memmove (which serves memcpy as well): chunks in the direction that
/// reads every source byte before the copy overwrites it.
fn copy(
    memory: &mut Memory<'_>,
    meter: &mut Meter,
    destination: u64,
    source: u64,
    length: u64,
) -> Result<(), BuiltinError> {
    memory.check(source, length, Access::Read)?;
    memory.check(destination, length, Access::Write)?;
    meter.fits(length.saturating_mul(2))?;
    let backward = destination > source && destination - source < length;
    let mut done = 0u64;
    let mut chunk = vec![0; length.min(CHUNK as u64) as usize];
    while done < length {
        let take = (length - done).min(CHUNK as u64);
        let offset = if backward { length - done - take } else { done };
        meter.take(memory, take * 2)?;
        let bytes = &mut chunk[..take as usize];
        memory.read(source + offset, bytes, Access::Read)?;
        memory.write(destination + offset, bytes)?;
        done += take;
    }
    Ok(())
}

/// How many of `want` bytes at `address` can be read, and the fault at the
/// first that cannot. `want` is cut so the range ends inside the address
/// space (the last byte of it is never mapped).
fn readable(memory: &Memory<'_>, address: u64, want: u64) -> (u64, Option<MemoryError>) {
    let want = want.min(u64::MAX - address).max(1);
    match memory.check(address, want, Access::Read) {
        Ok(()) => (want, None),
        Err(MemoryError::Fault {
            address: at,
            access,
            why,
        }) if at >= address && at - address < want => (
            at - address,
            Some(MemoryError::Fault {
                address: at,
                access,
                why,
            }),
        ),
        Err(error) => (0, Some(error)),
    }
}

/// strlen: reads as a byte-at-a-time scan does (it faults only at an
/// unreadable byte no terminator precedes), a chunk at a time.
fn string_length(
    memory: &mut Memory<'_>,
    meter: &mut Meter,
    address: u64,
) -> Result<u64, BuiltinError> {
    let mut length = 0u64;
    let mut chunk = [0_u8; SCAN_CHUNK];
    while length < MAX_SCAN {
        let at = address.wrapping_add(length);
        let want = (SCAN_CHUNK as u64).min(MAX_SCAN - length);
        let (count, fault) = readable(memory, at, want);
        let bytes = &mut chunk[..count as usize];
        memory.read(at, bytes, Access::Read)?;
        if let Some(position) = bytes.iter().position(|byte| *byte == 0) {
            meter.take(memory, position as u64 + 1)?;
            return Ok(length + position as u64);
        }
        meter.take(memory, count)?;
        if let Some(fault) = fault {
            return Err(fault.into());
        }
        length += count;
    }
    Err(BuiltinError::Unterminated(address))
}

/// memcmp (`strings` false), strcmp and strncmp. Reads as a scan of one
/// byte of `left`, then one of `right`, does.
fn compare(
    memory: &mut Memory<'_>,
    meter: &mut Meter,
    left: u64,
    right: u64,
    limit: Option<u64>,
    strings: bool,
) -> Result<u64, BuiltinError> {
    let limit = limit.unwrap_or(u64::MAX);
    let mut index = 0u64;
    let mut a = [0_u8; SCAN_CHUNK];
    let mut b = [0_u8; SCAN_CHUNK];
    while index < limit {
        if strings && index >= MAX_SCAN {
            return Err(BuiltinError::Unterminated(left));
        }
        let (at_left, at_right) = (left.wrapping_add(index), right.wrapping_add(index));
        let want = (SCAN_CHUNK as u64).min(limit - index);
        let (readable_left, fault_left) = readable(memory, at_left, want);
        let (readable_right, fault_right) = readable(memory, at_right, want);
        let count = readable_left.min(readable_right) as usize;
        memory.read(at_left, &mut a[..count], Access::Read)?;
        memory.read(at_right, &mut b[..count], Access::Read)?;
        for position in 0..count {
            let (x, y) = (a[position], b[position]);
            if x != y || (strings && x == 0) {
                meter.take(memory, 2 * (position as u64 + 1))?;
                return Ok((i32::from(x) - i32::from(y)) as u32 as u64);
            }
        }
        meter.take(memory, 2 * count as u64)?;
        if (count as u64) < want {
            let fault = if readable_left <= readable_right {
                fault_left
            } else {
                fault_right
            };
            if let Some(fault) = fault {
                return Err(fault.into());
            }
        }
        index += count as u64;
    }
    Ok(0)
}

/// Run a built-in on `arguments`; the value it returns. `budget` is the
/// steps the run has left: the call may touch [`BYTES_PER_STEP`] bytes for
/// each, and what it touched is added to `memory.charged_steps` whether or
/// not it completes.
pub(crate) fn run(
    builtin: Builtin,
    arguments: &[u64],
    memory: &mut Memory<'_>,
    heap: &mut Heap,
    budget: u64,
) -> Result<u64, BuiltinError> {
    let mut meter = Meter {
        allowance: budget.saturating_mul(BYTES_PER_STEP),
        used: 0,
    };
    let result = work(builtin, arguments, memory, heap, &mut meter);
    memory.charged_steps += meter.used.div_ceil(BYTES_PER_STEP);
    result
}

fn work(
    builtin: Builtin,
    arguments: &[u64],
    memory: &mut Memory<'_>,
    heap: &mut Heap,
    meter: &mut Meter,
) -> Result<u64, BuiltinError> {
    let argument = |index: usize| arguments.get(index).copied().unwrap_or(0);
    if matches!(
        builtin,
        Builtin::Memcpy | Builtin::Memmove | Builtin::Memset
    ) && argument(2) > memory.written_limit
    {
        return Err(BuiltinError::Memory(MemoryError::WriteLimit));
    }
    if heap.blocks >= MAX_BLOCKS && matches!(builtin, Builtin::Malloc | Builtin::Calloc) {
        heap.exhausted = true;
        return Ok(0);
    }
    let result = match builtin {
        Builtin::Memcpy | Builtin::Memmove => {
            copy(memory, meter, argument(0), argument(1), argument(2))?;
            argument(0)
        }
        Builtin::Memset => {
            let (destination, value, length) = (argument(0), argument(1) as u8, argument(2));
            memory.check(destination, length, Access::Write)?;
            meter.fits(length)?;
            let chunk = vec![value; (length.min(CHUNK as u64)) as usize];
            let mut done = 0u64;
            while done < length {
                let take = (length - done).min(CHUNK as u64) as usize;
                meter.take(memory, take as u64)?;
                memory.write(destination + done, &chunk[..take])?;
                done += take as u64;
            }
            destination
        }
        Builtin::Memcmp => compare(
            memory,
            meter,
            argument(0),
            argument(1),
            Some(argument(2)),
            false,
        )?,
        Builtin::Strcmp => compare(memory, meter, argument(0), argument(1), None, true)?,
        Builtin::Strncmp => compare(
            memory,
            meter,
            argument(0),
            argument(1),
            Some(argument(2)),
            true,
        )?,
        Builtin::Strlen => string_length(memory, meter, argument(0))?,
        Builtin::Strcpy => {
            let length = string_length(memory, meter, argument(1))?;
            copy(memory, meter, argument(0), argument(1), length + 1)?;
            argument(0)
        }
        Builtin::Malloc => heap.allocate(memory, argument(0)),
        Builtin::Calloc => match argument(0).checked_mul(argument(1)) {
            Some(size) => heap.allocate(memory, size),
            None => 0,
        },
        Builtin::Free => {
            let pointer = argument(0);
            if pointer != 0 {
                match memory.region_at_mut(pointer) {
                    Some(region)
                        if region.start == pointer
                            && matches!(region.kind, RegionKind::Heap { .. })
                            && !region.freed =>
                    {
                        region.freed = true;
                    }
                    _ => return Err(BuiltinError::BadFree(pointer)),
                }
            }
            0
        }
    };
    Ok(if builtin.returns_int() {
        result & 0xffff_ffff
    } else {
        result
    })
}

#[cfg(test)]
mod tests;

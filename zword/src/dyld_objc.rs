//! Objective-C metadata in a dyld shared cache: the cache's ObjC
//! optimization header (the header fields of new caches or libobjc's
//! `__objc_opt_ro` section in old ones), the shared selector table,
//! `header_info` records, selector references, and class and category
//! method lists, read through slide-info-decoded pointers.
//!
//! Layouts follow Apple's [objc4 shared cache header] and dyld's
//! [ObjC optimizer]; method lists follow [objc-runtime-new.h].
//!
//! [objc4 shared cache header]: https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-shared-cache.h
//! [ObjC optimizer]: https://github.com/apple-oss-distributions/dyld/blob/main/cache-builder/OptimizerObjC.cpp
//! [objc-runtime-new.h]: https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-runtime-new.h

use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use crate::{
    dyld_macho::ImageLayout,
    dyld_reader::{DyldFiles, H_OBJC_OPTS_OFFSET, H_OBJC_OPTS_SIZE, le_u32, le_u64},
};

const MAX_SELECTOR_CAPACITY: u32 = 1 << 22;
const MAX_HEADER_INFOS: u32 = 1 << 16;
const MAX_METHODS_PER_LIST: u32 = 1 << 16;
const MAX_CLASSES: u64 = 1 << 18;
const SMALL_METHOD_LIST: u32 = 0x8000_0000;
const DIRECT_SELECTORS: u32 = 0x4000_0000;
/// The low bits of `class_t::bits` are flags; the data pointer is above them.
const CLASS_DATA_MASK: u64 = 0x0000_7fff_ffff_fff8;
/// Pointer bits that address memory: strings and code are not 8-aligned,
/// so only the high (TBI/PAC) bits are dropped.
const ADDRESS_MASK: u64 = 0x0000_7fff_ffff_ffff;
/// Lists in one method list-of-lists (`relative_list_list_t`).
const MAX_LISTS_PER_LIST: u32 = 4096;

/// Method lists and method entries [`method_names`] examines for one image
/// when the caller keeps at most `max` names.
///
/// The name limit alone does not bound the work: an entry with no
/// implementation, an unreadable selector or an implementation in another
/// image is examined and not kept, and class records may share one
/// 65,536-entry list through 4,096-entry lists of lists (2^18 classes x 2 x
/// 4,096 x 65,536 entries). Entries examined exceed names kept in real
/// caches only by the categories other images add to this image's classes,
/// so sixteen steps per name the caller accepts (16.8 million for the
/// cache reader's limit of 2^20 names) is far above any image; reaching it
/// ends the walk with the names found and a partial reason.
pub fn method_step_budget(max: usize) -> u64 {
    (max as u64).saturating_mul(16).saturating_add(1024)
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjcOptimization {
    /// `cache_header` (new caches) or `objc_opt_ro` (libobjc's section).
    pub source: &'static str,
    pub address: u64,
    pub version: u32,
    pub flags: Option<u32>,
    pub selector_table: Option<u64>,
    pub header_info_ro: Option<u64>,
    pub relative_method_selector_base: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SelectorTable {
    pub address: u64,
    pub capacity: u32,
    pub occupied: u32,
    /// Header layout observed: `classic` or `prefixed` (leading zero word).
    pub layout: &'static str,
    /// String addresses of occupied slots, sorted.
    #[serde(skip)]
    pub strings: Vec<u64>,
}

impl SelectorTable {
    pub fn contains(&self, address: u64) -> bool {
        self.strings.binary_search(&address).is_ok()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HeaderInfo {
    pub index: u32,
    pub mach_header: u64,
    pub info: u64,
}

#[derive(Default)]
pub struct ObjcCache {
    optimization: OnceLock<Result<Option<ObjcOptimization>, String>>,
    selectors: OnceLock<Result<Option<Arc<SelectorTable>>, String>>,
    headers: OnceLock<Result<Arc<Vec<HeaderInfo>>, String>>,
}

impl DyldFiles {
    /// Locate the ObjC optimization header.
    pub fn objc_optimization(&self) -> Result<Option<ObjcOptimization>> {
        self.objc
            .optimization
            .get_or_init(|| find_optimization(self).map_err(|error| format!("{error:#}")))
            .clone()
            .map_err(|error| anyhow::anyhow!("{error}"))
    }

    /// The shared selector table with every occupied string address.
    pub fn selector_table(&self) -> Result<Option<Arc<SelectorTable>>> {
        self.objc
            .selectors
            .get_or_init(|| {
                (|| -> Result<Option<Arc<SelectorTable>>> {
                    let Some(address) =
                        self.objc_optimization()?.and_then(|opt| opt.selector_table)
                    else {
                        return Ok(None);
                    };
                    Ok(Some(Arc::new(read_selector_table(self, address)?)))
                })()
                .map_err(|error| format!("{error:#}"))
            })
            .clone()
            .map_err(|error| anyhow::anyhow!("{error}"))
    }

    /// The `header_info` records of the read-only header table.
    pub fn objc_header_infos(&self) -> Result<Arc<Vec<HeaderInfo>>> {
        self.objc
            .headers
            .get_or_init(|| {
                (|| -> Result<Arc<Vec<HeaderInfo>>> {
                    let Some(address) =
                        self.objc_optimization()?.and_then(|opt| opt.header_info_ro)
                    else {
                        return Ok(Arc::new(Vec::new()));
                    };
                    Ok(Arc::new(read_header_infos(self, address)?))
                })()
                .map_err(|error| format!("{error:#}"))
            })
            .clone()
            .map_err(|error| anyhow::anyhow!("{error}"))
    }
}

fn find_optimization(files: &DyldFiles) -> Result<Option<ObjcOptimization>> {
    let offset = files.header_u64(H_OBJC_OPTS_OFFSET).unwrap_or(0);
    let size = files.header_u64(H_OBJC_OPTS_SIZE).unwrap_or(0);
    if offset != 0 && size >= 56 {
        // objc_optimization_header: version, flags, then cache VM offsets.
        let address = files
            .base_address
            .checked_add(offset)
            .context("objc opts overflow")?;
        let bytes = files.read_vm_vec(address, 56)?;
        let at = |field: usize| {
            le_u64(&bytes, field)
                .filter(|value| *value != 0)
                .map(|value| files.base_address.wrapping_add(value))
        };
        return Ok(Some(ObjcOptimization {
            source: "cache_header",
            address,
            version: le_u32(&bytes, 0).unwrap_or(0),
            flags: le_u32(&bytes, 4),
            header_info_ro: at(8),
            selector_table: at(24),
            relative_method_selector_base: at(48),
        }));
    }
    // Older caches: libobjc's __TEXT,__objc_opt_ro section.
    let Some(libobjc) = files
        .find_images("/libobjc.A.dylib", 2)?
        .into_iter()
        .find(|image| {
            image
                .path
                .as_deref()
                .is_some_and(|path| path.ends_with("/libobjc.A.dylib"))
        })
    else {
        return Ok(None);
    };
    let layout = files.layout(libobjc.index)?;
    let Some(section) = layout
        .sections
        .iter()
        .find(|section| section.name == "__objc_opt_ro")
    else {
        return Ok(None);
    };
    let bytes = files.read_vm_vec(section.address, section.size.min(64) as usize)?;
    let version = le_u32(&bytes, 0).context("truncated objc_opt_t")?;
    let base = section.address;
    let relative = |field: usize| -> Option<u64> {
        let value = i64::from(le_u32(&bytes, field)? as i32);
        (value != 0).then(|| base.wrapping_add_signed(value))
    };
    // objc_opt_t versions 12 and 13 have no flags word; 15 and 16 do.
    let (flags, selector, header_ro, relative_base) = match version {
        12 | 13 => (None, relative(4), relative(8), None),
        15 => (le_u32(&bytes, 4), relative(8), relative(12), None),
        16 => (
            le_u32(&bytes, 4),
            relative(8),
            relative(12),
            le_u64(&bytes, 40)
                .filter(|value| *value != 0)
                .map(|value| base.wrapping_add_signed(value as i64)),
        ),
        other => bail!("unsupported objc_opt_t version {other}"),
    };
    Ok(Some(ObjcOptimization {
        source: "objc_opt_ro",
        address: base,
        version,
        flags,
        selector_table: selector,
        header_info_ro: header_ro,
        relative_method_selector_base: relative_base,
    }))
}

/// Parse an `objc_stringhash_t` and collect its occupied string addresses.
pub fn read_selector_table(files: &DyldFiles, address: u64) -> Result<SelectorTable> {
    let header = files.read_vm_vec(address, 32)?;
    let word = |at: usize| le_u32(&header, at).unwrap_or(0);
    // Two observed layouts of the 32-byte header:
    // classic: capacity, occupied, shift, mask, sentinel, rounded tab, salt.
    // prefixed (iOS 27 caches): 0, capacity, occupied, shift, mask, sentinel, salt;
    // the tab is mask + 1 bytes and empty slots hold offset 0.
    let prefixed = word(0) == 0
        && word(4).is_power_of_two()
        && word(8) <= word(4)
        && (word(16).wrapping_add(1)).is_power_of_two()
        && word(12) == 64 - word(4).trailing_zeros();
    let (capacity, occupied, mask, rounded_tab) = if prefixed {
        (word(4), word(8), word(16), 0)
    } else {
        (word(0), word(4), word(12), word(20))
    };
    ensure!(
        capacity <= MAX_SELECTOR_CAPACITY && occupied <= capacity,
        "selector table capacity {capacity} exceeds the limit or its occupancy"
    );
    ensure!(
        mask < MAX_SELECTOR_CAPACITY && (mask == 0 || (mask + 1).is_power_of_two()),
        "selector table mask is invalid"
    );
    // Newer tables round the tab up and record its size; older use mask+1.
    let tab = u64::from(rounded_tab.max(mask + 1));
    let offsets = address + 32 + 256 * 4 + tab + u64::from(capacity);
    let bytes = files.read_vm_vec(offsets, capacity as usize * 4)?;
    let mut strings: Vec<u64> = bytes
        .chunks_exact(4)
        .filter_map(|offset| {
            let offset = i32::from_le_bytes(offset.try_into().unwrap());
            // Empty slots point at the zero sentinel word at offset 16.
            (offset != 16 && offset != 0).then(|| address.wrapping_add_signed(i64::from(offset)))
        })
        .collect();
    strings.sort_unstable();
    strings.dedup();
    Ok(SelectorTable {
        address,
        capacity,
        occupied,
        layout: if prefixed { "prefixed" } else { "classic" },
        strings,
    })
}

fn read_header_infos(files: &DyldFiles, address: u64) -> Result<Vec<HeaderInfo>> {
    let header = files.read_vm_vec(address, 8)?;
    let count = le_u32(&header, 0).unwrap_or(0);
    let entsize = le_u32(&header, 4).unwrap_or(0);
    ensure!(
        count <= MAX_HEADER_INFOS,
        "header_info count exceeds the limit"
    );
    let word = if files.is_64() { 8 } else { 4 };
    ensure!(
        entsize >= 2 * word && entsize <= 64,
        "header_info entry size {entsize} is invalid"
    );
    let bytes = files.read_vm_vec(address + 8, (count * entsize) as usize)?;
    Ok(bytes
        .chunks_exact(entsize as usize)
        .enumerate()
        .map(|(index, row)| {
            let entry = address + 8 + index as u64 * u64::from(entsize);
            let (mhdr, info) = if word == 8 {
                (
                    le_u64(row, 0).unwrap_or(0) as i64,
                    le_u64(row, 8).unwrap_or(0) as i64,
                )
            } else {
                (
                    i64::from(le_u32(row, 0).unwrap_or(0) as i32),
                    i64::from(le_u32(row, 4).unwrap_or(0) as i32),
                )
            };
            // Each offset is relative to its own field.
            HeaderInfo {
                index: index as u32,
                mach_header: entry.wrapping_add_signed(mhdr),
                info: (entry + u64::from(word)).wrapping_add_signed(info),
            }
        })
        .collect())
}

/// A selector reference and what it resolves to.
#[derive(Debug, Clone, Serialize)]
pub struct SelectorReference {
    pub slot: u64,
    pub target: u64,
    pub selector: Option<String>,
    /// Whether the target is an occupied string of the shared selector table.
    pub in_shared_table: Option<bool>,
}

/// The selector references of one image, bounded.
pub fn selector_references(
    files: &DyldFiles,
    layout: &ImageLayout,
    offset: usize,
    limit: usize,
) -> Result<(Vec<SelectorReference>, usize)> {
    let table = files.selector_table().ok().flatten();
    let word = if layout.is_64 { 8 } else { 4 };
    // The total is arithmetic on the declared section sizes and only the
    // requested page is visited: a section header may declare 2^60 slots,
    // and listing them before paging allocated one entry per declared slot.
    let mut total = 0u64;
    let mut skip = offset as u64;
    let mut out = Vec::new();
    for section in layout
        .sections
        .iter()
        .filter(|s| s.name == "__objc_selrefs")
    {
        let count = section.size / word;
        total = total.saturating_add(count);
        let first = skip.min(count);
        skip -= first;
        let wanted = (limit - out.len()) as u64;
        for index in first..first.saturating_add(wanted).min(count) {
            let slot = index
                .checked_mul(word)
                .and_then(|offset| section.address.checked_add(offset))
                .context("selector reference address overflows")?;
            let target = files.resolved_pointer(slot)?;
            out.push(SelectorReference {
                slot,
                target,
                selector: files.read_cstring(target).ok().flatten(),
                in_shared_table: table.as_ref().map(|table| table.contains(target)),
            });
        }
    }
    Ok((out, usize::try_from(total).unwrap_or(usize::MAX)))
}

fn pointer(files: &DyldFiles, address: u64) -> Result<u64> {
    files.resolved_pointer(address)
}

fn class_name(files: &DyldFiles, class: u64, is_64: bool) -> Result<Option<String>> {
    let ro = class_ro(files, class, is_64)?;
    let name = pointer(files, ro + if is_64 { 24 } else { 16 })?;
    files.read_cstring(name & ADDRESS_MASK)
}

/// The method lists a `baseMethods` pointer names. Bit 0 marks a shared
/// cache list of lists (`relative_list_list_t`: u32 entsize, u32 count,
/// then 64-bit entries whose low 16 bits are an image index and whose
/// signed high 48 bits are the list's offset from the entry).
fn method_lists(files: &DyldFiles, pointer: u64) -> Result<Vec<u64>> {
    let address = pointer & ADDRESS_MASK & !1;
    if address == 0 {
        return Ok(Vec::new());
    }
    if pointer & 1 == 0 {
        return Ok(vec![address]);
    }
    let header = files.read_vm_vec(address, 8)?;
    let entsize = le_u32(&header, 0).unwrap_or(0);
    let count = le_u32(&header, 4).unwrap_or(0);
    ensure!(
        entsize == 8 && count <= MAX_LISTS_PER_LIST,
        "method list of lists has entry size {entsize} and count {count}"
    );
    let bytes = files.read_vm_vec(address + 8, count as usize * 8)?;
    Ok(bytes
        .chunks_exact(8)
        .enumerate()
        .map(|(index, raw)| {
            let raw = i64::from_le_bytes(raw.try_into().unwrap());
            (address + 8 + index as u64 * 8).wrapping_add_signed(raw >> 16)
        })
        .collect())
}

fn class_ro(files: &DyldFiles, class: u64, is_64: bool) -> Result<u64> {
    let bits = pointer(files, class + if is_64 { 32 } else { 16 })?;
    let ro = bits & if is_64 { CLASS_DATA_MASK } else { 0xffff_fffc };
    ensure!(ro != 0, "class 0x{class:x} has no data pointer");
    Ok(ro)
}

/// Read one method list: `(imp, selector)` pairs. `selrefs` are the
/// image's `__objc_selrefs` ranges.
fn method_list(
    files: &DyldFiles,
    list: u64,
    is_64: bool,
    relative_base: Option<u64>,
    selrefs: &[std::ops::Range<u64>],
    out: &mut Vec<(u64, String)>,
    max: usize,
    steps: &mut u64,
) -> Result<bool> {
    if list == 0 {
        return Ok(true);
    }
    // A list costs a step even when it is empty, an entry costs one even
    // when it is not kept (see `method_step_budget`).
    if *steps == 0 {
        return Ok(false);
    }
    *steps -= 1;
    let header = files.read_vm_vec(list, 8)?;
    let flags = le_u32(&header, 0).unwrap_or(0);
    let count = le_u32(&header, 4).unwrap_or(0);
    ensure!(
        count <= MAX_METHODS_PER_LIST,
        "method list count exceeds the limit"
    );
    if count == 0 {
        // Empty lists (seen as `{0, 0}` in iOS 27 lists of lists) carry no entry size.
        return Ok(true);
    }
    let entsize = u64::from(flags & 0xfffc);
    let small = flags & SMALL_METHOD_LIST != 0;
    let word = if is_64 { 8 } else { 4 };
    ensure!(
        if small {
            entsize >= 12
        } else {
            entsize >= 3 * word
        },
        "method list 0x{list:x} entry size {entsize} (count {count}) is too small"
    );
    for index in 0..u64::from(count) {
        if out.len() >= max || *steps == 0 {
            return Ok(false);
        }
        *steps -= 1;
        let entry = list + 8 + index * entsize;
        let (selector, imp) = if small {
            let bytes = files.read_vm_vec(entry, 12)?;
            let name = i64::from(le_u32(&bytes, 0).unwrap_or(0) as i32);
            let imp = i64::from(le_u32(&bytes, 8).unwrap_or(0) as i32);
            let selector = if flags & DIRECT_SELECTORS != 0 {
                relative_base
                    .context("direct selectors need the relative method selector base")?
                    .wrapping_add_signed(name)
            } else {
                // objc4 `method_t::name()`: outside the cache a small
                // method names a selector reference; in caches before
                // direct selectors (iOS 14 and 15) the entry-relative
                // offset reaches the selector string itself.
                let target = entry.wrapping_add_signed(name);
                if selrefs.iter().any(|range| range.contains(&target)) {
                    pointer(files, target)?
                } else {
                    target
                }
            };
            (selector, (entry + 8).wrapping_add_signed(imp))
        } else {
            (pointer(files, entry)?, pointer(files, entry + 2 * word)?)
        };
        if imp == 0 {
            continue;
        }
        if let Some(name) = files.read_cstring(selector & ADDRESS_MASK)? {
            out.push((imp & ADDRESS_MASK, name));
        }
    }
    Ok(true)
}

/// Names `-[Class selector]` and `+[Class selector]` for every method
/// implementation in the image's class and category lists.
pub fn method_names(
    files: &DyldFiles,
    layout: &ImageLayout,
    max: usize,
) -> Result<(Vec<(u64, String)>, Option<String>)> {
    method_names_with_budget(files, layout, max, method_step_budget(max))
}

/// [`method_names`] with the step budget given (tests use a small one).
pub fn method_names_with_budget(
    files: &DyldFiles,
    layout: &ImageLayout,
    max: usize,
    budget: u64,
) -> Result<(Vec<(u64, String)>, Option<String>)> {
    let word = if layout.is_64 { 8 } else { 4 };
    let classes: Vec<_> = layout
        .sections
        .iter()
        .filter(|section| section.name == "__objc_classlist")
        .collect();
    let categories: Vec<_> = layout
        .sections
        .iter()
        .filter(|section| section.name == "__objc_catlist")
        .collect();
    if classes.is_empty() && categories.is_empty() {
        return Ok((Vec::new(), None));
    }
    let relative_base = files
        .objc_optimization()
        .ok()
        .flatten()
        .and_then(|opt| opt.relative_method_selector_base);
    let selrefs: Vec<_> = layout
        .sections
        .iter()
        .filter(|section| section.name == "__objc_selrefs")
        .map(|section| section.range())
        .collect();
    let mut names = Vec::new();
    let mut complete = true;
    let mut failures = 0usize;
    let mut first_failure: Option<String> = None;
    let mut methods = Vec::new();
    let mut steps = budget;
    for section in classes {
        let count = (section.size / word).min(MAX_CLASSES);
        complete &= count == section.size / word;
        for index in 0..count {
            if steps == 0 {
                complete = false;
                break;
            }
            let result = (|| -> Result<()> {
                let class = pointer(files, section.address + index * word)?;
                let name =
                    class_name(files, class, layout.is_64)?.unwrap_or_else(|| "?".to_owned());
                for (meta, prefix) in [(false, '-'), (true, '+')] {
                    let target = if meta { pointer(files, class)? } else { class };
                    let ro = class_ro(files, target, layout.is_64)?;
                    let list = pointer(files, ro + if layout.is_64 { 32 } else { 20 })?;
                    methods.clear();
                    for list in method_lists(files, list)? {
                        complete &= method_list(
                            files,
                            list,
                            layout.is_64,
                            relative_base,
                            &selrefs,
                            &mut methods,
                            max.saturating_sub(names.len()),
                            &mut steps,
                        )?;
                    }
                    // A list of lists also carries categories of other
                    // images: name only implementations in this image.
                    for (imp, selector) in methods.drain(..) {
                        if layout.contains(imp) {
                            names.push((imp, format!("{prefix}[{name} {selector}]")));
                        }
                    }
                }
                Ok(())
            })();
            if let Err(error) = result {
                complete = false;
                failures += 1;
                first_failure.get_or_insert_with(|| format!("{error:#}"));
            }
        }
    }
    for section in categories {
        let count = (section.size / word).min(MAX_CLASSES);
        complete &= count == section.size / word;
        for index in 0..count {
            if steps == 0 {
                complete = false;
                break;
            }
            let result = (|| -> Result<()> {
                let category = pointer(files, section.address + index * word)?;
                let category_name = files
                    .read_cstring(pointer(files, category)? & ADDRESS_MASK)?
                    .unwrap_or_default();
                let class = pointer(files, category + word)?;
                let class = if class == 0 {
                    "?".to_owned()
                } else {
                    class_name(files, class & ADDRESS_MASK, layout.is_64)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "?".to_owned())
                };
                for (field, prefix) in [(2, '-'), (3, '+')] {
                    let list = pointer(files, category + field * word)?;
                    methods.clear();
                    for list in method_lists(files, list)? {
                        complete &= method_list(
                            files,
                            list,
                            layout.is_64,
                            relative_base,
                            &selrefs,
                            &mut methods,
                            max.saturating_sub(names.len()),
                            &mut steps,
                        )?;
                    }
                    for (imp, selector) in methods.drain(..) {
                        names.push((
                            imp,
                            format!("{prefix}[{class}({category_name}) {selector}]"),
                        ));
                    }
                }
                Ok(())
            })();
            if let Err(error) = result {
                complete = false;
                failures += 1;
                first_failure.get_or_insert_with(|| format!("{error:#}"));
            }
        }
    }
    let reason = (!complete).then(|| match first_failure {
        Some(first) => format!("{failures} classes or categories failed; first: {first}"),
        None => format!(
            "a method list or class list limit was reached ({} of {} method list steps used)",
            budget - steps,
            budget
        ),
    });
    Ok((names, reason))
}

/// Class names of one image's class list, bounded.
pub fn class_names(
    files: &DyldFiles,
    layout: &ImageLayout,
    limit: usize,
) -> Result<Vec<(u64, Option<String>)>> {
    let word = if layout.is_64 { 8 } else { 4 };
    let mut out = Vec::new();
    for section in layout
        .sections
        .iter()
        .filter(|s| s.name == "__objc_classlist")
    {
        for index in 0..section.size / word {
            if out.len() >= limit {
                return Ok(out);
            }
            let class = pointer(files, section.address + index * word)?;
            out.push((class, class_name(files, class, layout.is_64).ok().flatten()));
        }
    }
    Ok(out)
}

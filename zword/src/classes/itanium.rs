//! Itanium C++ ABI RTTI (ELF, Mach-O, and PE images built by MinGW).
//!
//! A typeinfo object of a polymorphic class starts with a pointer to the
//! vtable of `__cxxabiv1::__class_type_info`, `__si_class_type_info` or
//! `__vmi_class_type_info` (plus 16) and a pointer to its mangled name:
//!
//! ```text
//! __class_type_info:     vptr, name
//! __si_class_type_info:  vptr, name, base typeinfo
//! __vmi_class_type_info: vptr, name, u32 flags, u32 base_count,
//!                        { base typeinfo, i64 offset_flags }[base_count]
//!                        (offset = offset_flags >> 8; bit 0 virtual,
//!                        bit 1 public)
//! vtable:                [vbase and vcall offsets], offset_to_top,
//!                        typeinfo, slot 0 (the address point), slot 1, ...
//! ```
//!
//! Typeinfo objects are found where the image says so: a slot the loader
//! binds to one of those three vtables (an ELF relocation, a Mach-O bind,
//! a MinGW pseudo-relocation), a `_ZTI` symbol, or a word equal to one of
//! those vtables plus 16 when the image defines them (static linking). A
//! vtable is a typeinfo pointer preceded by an offset-to-top word (zero or
//! negative, not itself a pointer).

use std::collections::{BTreeMap, HashMap, HashSet};

use super::{
    Abi, Base, Class, ClassModel, Data, MAX_BASES, MAX_CLASSES, MAX_SLOTS, MAX_VTABLES, SlotTarget,
    Source, Symbols, Vtable, demangle,
};
use crate::image::Image;

const CLASS: &str = "_ZTVN10__cxxabiv117__class_type_infoE";
const SI_CLASS: &str = "_ZTVN10__cxxabiv120__si_class_type_infoE";
const VMI_CLASS: &str = "_ZTVN10__cxxabiv121__vmi_class_type_infoE";
/// Largest magnitude of an offset-to-top accepted.
const MAX_OFFSET_TO_TOP: i64 = 1 << 20;

/// The typeinfo kind a bound vtable symbol names.
fn kind_of(name: &str) -> Option<&'static str> {
    let name = name.split('@').next().unwrap_or(name);
    let name = name.strip_prefix("__imp_").unwrap_or(name);
    match name {
        CLASS => Some("class"),
        SI_CLASS => Some("si_class"),
        VMI_CLASS => Some("vmi_class"),
        _ => None,
    }
}

/// Whether a bound symbol is the run-time routine of a pure or deleted
/// virtual function.
pub(super) fn pure_routine(name: &str) -> bool {
    let name = name.split('@').next().unwrap_or(name);
    matches!(
        name.trim_start_matches('_'),
        "cxa_pure_virtual" | "cxa_deleted_virtual" | "purecall"
    )
}

/// A typeinfo name string as shown: `(shown, raw, demangled)`.
fn type_name(raw: &str) -> (String, bool) {
    // GCC marks a type local to a translation unit with a leading '*'.
    let body = raw.strip_prefix('*').unwrap_or(raw);
    match demangle::itanium_type(body) {
        Some(name) => (name, true),
        None => (raw.to_owned(), false),
    }
}

/// The class a `_ZTI` symbol names, for an imported base.
fn typeinfo_symbol_name(symbol: &str) -> Option<String> {
    let symbol = symbol.split('@').next().unwrap_or(symbol);
    let symbol = symbol.strip_prefix("__imp_").unwrap_or(symbol);
    let body = symbol.strip_prefix("_ZTI")?;
    demangle::itanium_type(body).or_else(|| Some(body.to_owned()))
}

/// MinGW's version 2 runtime pseudo-relocations: `{0, 0, 1}` then
/// `{sym, target, flags}` rows whose `sym` is an import address table slot.
/// A row whose slot is named by one of the typeinfo vtables binds its
/// target as an ELF relocation would.
pub(super) fn mingw_pseudo_relocations(data: &mut Data, symbols: &Symbols, base: u64) {
    if base == 0 {
        return;
    }
    let mut found = Vec::new();
    for (start, bytes) in &data.blocks {
        // Block addresses come from the section table: a block may sit at
        // the top of the address space.
        let (Some(first), Some(end)) = (
            start.checked_next_multiple_of(4),
            start.checked_add(bytes.len() as u64),
        ) else {
            continue;
        };
        let mut at = first;
        // `at + 24 <= end` holds inside the loop, so `at + n` for n <= 24
        // cannot overflow there.
        while at
            .checked_add(24)
            .is_some_and(|header_end| header_end <= end)
        {
            if data.u32(at) == Some(0) && data.u32(at + 4) == Some(0) && data.u32(at + 8) == Some(1)
            {
                let mut row = at + 12;
                let mut rows = 0;
                while rows < 1_000_000 {
                    if row.checked_add(12).is_none() {
                        break;
                    }
                    let (Some(sym), Some(target), Some(flags)) =
                        (data.u32(row), data.u32(row + 4), data.u32(row + 8))
                    else {
                        break;
                    };
                    // The image base is a header field: base + RVA may not fit.
                    let (Some(import), Some(slot)) = (
                        base.checked_add(u64::from(sym)),
                        base.checked_add(u64::from(target)),
                    ) else {
                        break;
                    };
                    let Some(slot_name) = symbols.imports.get(&import) else {
                        break;
                    };
                    if flags & 0xff == 64 {
                        found.push((slot, slot_name.to_owned()));
                    }
                    row += 12;
                    rows += 1;
                }
                if rows > 0 {
                    at = row;
                    continue;
                }
            }
            at += 4;
        }
    }
    for (target, name) in found {
        data.bound.insert(target, name);
    }
}

/// Typeinfo objects of the image, by address, with their kind.
fn typeinfos(data: &Data, symbols: &Symbols) -> BTreeMap<u64, &'static str> {
    let mut found = BTreeMap::new();
    for (&address, name) in &data.bound {
        if let Some(kind) = kind_of(name) {
            found.insert(address, kind);
        }
    }
    if let Some(table) = &data.fixups {
        for fixup in &table.fixups {
            if let crate::macho_fixups::FixupTarget::Bind { import, .. } = fixup.target
                && let Some(name) = table.import(import).and_then(|row| row.name.as_deref())
                && let Some(kind) = kind_of(name.strip_prefix('_').unwrap_or(name))
            {
                found.insert(fixup.location, kind);
            }
        }
    }
    // Static linking: the image defines the three vtables itself.
    let mut defined: HashMap<u64, &'static str> = HashMap::new();
    for (&address, names) in &symbols.data {
        for name in names {
            if let Some(kind) = kind_of(name) {
                defined.insert(address.wrapping_add(16), kind);
            }
        }
    }
    if !defined.is_empty() {
        for word in data.words() {
            if let Some(value) = data.pointer(word)
                && let Some(&kind) = defined.get(&value)
            {
                found.insert(word, kind);
            }
        }
    }
    // `_ZTI` symbols whose first word names a class kind.
    for (&address, names) in &symbols.data {
        if names.iter().any(|name| name.starts_with("_ZTI")) && !found.contains_key(&address) {
            let kind = data
                .bound(address)
                .and_then(kind_of)
                .or_else(|| data.pointer(address).and_then(|v| defined.get(&v).copied()));
            if let Some(kind) = kind {
                found.insert(address, kind);
            }
        }
    }
    found
}

/// What a base pointer of a typeinfo names.
enum BaseRef {
    Local(u64),
    Imported(String),
}

fn base_ref(data: &Data, at: u64) -> Option<BaseRef> {
    if data.defined.contains_key(&at) {
        return data.pointer(at).map(BaseRef::Local);
    }
    if let Some(name) = data.bound(at) {
        return Some(BaseRef::Imported(
            typeinfo_symbol_name(name).unwrap_or_else(|| name.to_owned()),
        ));
    }
    data.pointer(at).map(BaseRef::Local)
}

pub(super) fn read(image: &Image, data: &Data, symbols: &Symbols, model: &mut ClassModel) {
    let found = typeinfos(data, symbols);
    if found.is_empty() {
        return;
    }
    model.abi = Abi::Itanium;
    let arm64 = image.info.architecture == "aarch64";
    // Classes.
    let mut class_at: HashMap<u64, usize> = HashMap::new();
    let mut extents: Vec<(u64, u64)> = Vec::new();
    let mut base_counts: HashMap<u64, usize> = HashMap::new();
    for (&address, &kind) in &found {
        if model.classes.len() >= MAX_CLASSES {
            model.reason(format!("more than {MAX_CLASSES} classes"));
            break;
        }
        // A type_info address comes from the file (a binding or a fixup).
        // Its fields and extent are read up to `24 + 16 * MAX_BASES` bytes
        // past it, so one too close to the top of the address space is
        // left out and the model marked partial.
        if address.checked_add(24 + 16 * MAX_BASES as u64).is_none() {
            model.reason(
                "a type_info address too close to the end of the address space was skipped",
            );
            continue;
        }
        let Some(mut name_at) = data.pointer(address + 8) else {
            continue;
        };
        if arm64 {
            // Apple's non-unique RTTI flag in the top bit.
            name_at &= !(1 << 63);
        }
        let Some(raw) = data.c_string(image, name_at) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let (name, demangled) = type_name(&raw);
        let count = if kind == "vmi_class" {
            data.u32(address + 20).unwrap_or(0) as usize
        } else {
            0
        };
        base_counts.insert(address, count);
        let size = match kind {
            "class" => 16,
            "si_class" => 24,
            _ => 24 + 16 * count.min(MAX_BASES) as u64,
        };
        extents.push((address, address + size));
        class_at.insert(address, model.classes.len());
        model.classes.push(Class {
            name,
            raw_name: Some(raw),
            demangled,
            source: Source::ItaniumRtti,
            type_info: Some(address),
            kind: Some(kind),
            hierarchy: None,
            bases: Vec::new(),
            bases_partial: false,
            vtables: Vec::new(),
            derived: Vec::new(),
            constructors: Vec::new(),
            destructors: Vec::new(),
            methods: Vec::new(),
        });
    }
    // Bases.
    let names: Vec<String> = model.classes.iter().map(|c| c.name.clone()).collect();
    let resolve = |reference: BaseRef| match reference {
        BaseRef::Local(address) => class_at
            .get(&address)
            .map(|&index| (names[index].clone(), Some(index)))
            .or(Some((format!("typeinfo_{address:x}"), None))),
        BaseRef::Imported(name) => Some((name, None)),
    };
    for (&address, &index) in &class_at {
        let kind = model.classes[index].kind;
        match kind {
            Some("si_class") => match base_ref(data, address + 16).and_then(resolve) {
                Some((name, class)) => model.classes[index].bases.push(Base {
                    name,
                    class,
                    offset: 0,
                    virtual_base: false,
                    public: true,
                    direct: true,
                    evidence: address + 16,
                }),
                None => model.classes[index].bases_partial = true,
            },
            Some("vmi_class") => {
                let count = base_counts.get(&address).copied().unwrap_or(0);
                if count > MAX_BASES {
                    model.classes[index].bases_partial = true;
                }
                for base in 0..count.min(MAX_BASES) as u64 {
                    let entry = address + 24 + 16 * base;
                    let (Some((name, class)), Some(flags)) = (
                        base_ref(data, entry).and_then(resolve),
                        data.raw64(entry + 8),
                    ) else {
                        model.classes[index].bases_partial = true;
                        continue;
                    };
                    let flags = flags as i64;
                    model.classes[index].bases.push(Base {
                        name,
                        class,
                        offset: flags >> 8,
                        virtual_base: flags & 1 != 0,
                        public: flags & 2 != 0,
                        direct: true,
                        evidence: entry,
                    });
                }
            }
            _ => {}
        }
    }
    // Vtables.
    extents.sort_unstable();
    let inside_typeinfo = |word: u64| {
        let position = extents.partition_point(|&(start, _)| start <= word);
        position > 0 && word < extents[position - 1].1
    };
    let mut headers: Vec<(u64, usize, i64)> = Vec::new();
    for word in data.words() {
        let Some(value) = data.pointer(word) else {
            continue;
        };
        let Some(&class) = class_at.get(&value) else {
            continue;
        };
        if inside_typeinfo(word) || word < 8 || data.relocated(word - 8) {
            continue;
        }
        let Some(offset_to_top) = data.raw64(word - 8).map(|raw| raw as i64) else {
            continue;
        };
        if offset_to_top > 0 || offset_to_top <= -MAX_OFFSET_TO_TOP || offset_to_top % 4 != 0 {
            continue;
        }
        headers.push((word, class, offset_to_top));
    }
    let boundaries: HashSet<u64> = headers
        .iter()
        .flat_map(|&(word, _, _)| [word - 8, word])
        .collect();
    let slot_at = |at: u64| -> Option<SlotTarget> {
        // A typeinfo object (its first word is bound too) ends a table.
        if inside_typeinfo(at) {
            return None;
        }
        if let Some(value) = data.pointer(at)
            && data.is_code(value)
        {
            return Some(SlotTarget::Code(value));
        }
        if let Some(name) = data.bound(at) {
            let bare = name.split('@').next().unwrap_or(name);
            // A bound slot is a function of another module only when its
            // name says so: a pure-virtual routine or a mangled function
            // (static data members are bound the same way).
            let function = pure_routine(bare)
                || (bare.starts_with("_Z")
                    && !bare.starts_with("_ZT")
                    && demangle::itanium_symbol(bare).is_some_and(|symbol| {
                        symbol.special.is_none() && symbol.text.contains('(')
                    }));
            if !function {
                return None;
            }
            return Some(SlotTarget::Import(name.to_owned()));
        }
        match data.pointer(at) {
            Some(value) if data.is_code(value) => Some(SlotTarget::Code(value)),
            _ => None,
        }
    };
    for (word, class, offset_to_top) in headers {
        if model.vtables.len() >= MAX_VTABLES {
            model.reason(format!("more than {MAX_VTABLES} vtables"));
            break;
        }
        let table = word + 8;
        let mut slots = Vec::new();
        let mut end = "non_code_word";
        let mut slot = 0u64;
        while slot <= MAX_SLOTS as u64 {
            if slot == MAX_SLOTS as u64 {
                end = "slot_bound";
                break;
            }
            let at = table + 8 * slot;
            if boundaries.contains(&at) {
                end = "next_table";
                break;
            }
            if let Some(target) = slot_at(at) {
                slots.push(target);
                slot += 1;
                continue;
            }
            // Zero words between slots (GCC's destructors of an abstract
            // class) are kept when a slot follows within four words.
            if data.raw64(at) == Some(0) && !data.relocated(at) {
                let mut run = 1u64;
                let mut resumes = false;
                while run <= 4 {
                    let next = at + 8 * run;
                    if boundaries.contains(&next) {
                        break;
                    }
                    if slot_at(next).is_some() {
                        resumes = true;
                        break;
                    }
                    if data.raw64(next) != Some(0) || data.relocated(next) {
                        break;
                    }
                    run += 1;
                }
                if resumes {
                    for _ in 0..run {
                        slots.push(SlotTarget::Null);
                    }
                    slot += run;
                    continue;
                }
            }
            if data.raw64(at).is_none() {
                end = "unreadable";
            }
            break;
        }
        // A table without one slot is kept only when the loader writes its
        // typeinfo word (a relocated pointer): the same two words also occur
        // in relocation rows and other metadata.
        if image.info.format == "elf"
            && slots.iter().all(|slot| *slot == SlotTarget::Null)
            && !data.relocated(word)
        {
            continue;
        }
        model.vtables.push(Vtable {
            address: table,
            class: Some(class),
            offset: -offset_to_top,
            header: Some(word),
            slots,
            end,
            source: Source::ItaniumRtti,
            stores: Vec::new(),
        });
    }
}

/// Members, constructors and destructors named by the image's function
/// symbols (Itanium `_Z` and MSVC `?` names).
pub(super) fn symbol_members(symbols: &Symbols, model: &mut ClassModel) {
    if model.classes.is_empty() {
        return;
    }
    let mut seen: std::collections::HashMap<(usize, Member), std::collections::HashSet<u64>> =
        std::collections::HashMap::new();
    for (address, raw) in &symbols.functions {
        let (scope, text, structor) = if raw.starts_with("_Z") {
            let Some(symbol) = demangle::itanium_symbol(raw) else {
                continue;
            };
            if symbol.special.is_some() {
                continue;
            }
            let Some(scope) = symbol.scope.clone() else {
                continue;
            };
            (scope, symbol.text, symbol.structor)
        } else if raw.starts_with('?') {
            let Some(name) = crate::demangle_msvc::qualified_name(raw) else {
                continue;
            };
            let Some((scope, last)) = name.rsplit_once("::") else {
                continue;
            };
            let structor = if raw.starts_with("??0") {
                Some(demangle::Structor::Constructor(1))
            } else if raw.starts_with("??1") || last.starts_with('~') {
                Some(demangle::Structor::Destructor(1))
            } else {
                None
            };
            (scope.to_owned(), name.clone(), structor)
        } else {
            continue;
        };
        let Some(index) = model.class(&scope) else {
            continue;
        };
        let class = &mut model.classes[index];
        let kind = match structor {
            Some(demangle::Structor::Constructor(_)) => Member::Constructor,
            Some(demangle::Structor::Destructor(_)) => Member::Destructor,
            None if class.methods.len() >= 4096 => continue,
            None => Member::Method,
        };
        // The addresses each list holds, seeded from the list on first use:
        // searching the list per symbol was quadratic for a class that many
        // symbols name (P2-M16).
        let known = seen.entry((index, kind)).or_insert_with(|| match kind {
            Member::Constructor => class.constructors.iter().map(|(at, _)| *at).collect(),
            Member::Destructor => class.destructors.iter().map(|(at, _)| *at).collect(),
            Member::Method => class.methods.iter().map(|(at, _)| *at).collect(),
        });
        #[cfg(test)]
        super::scan_work(1);
        if !known.insert(*address) {
            continue;
        }
        match kind {
            Member::Constructor => class.constructors.push((*address, Source::Symbol)),
            Member::Destructor => class.destructors.push((*address, Source::Symbol)),
            Member::Method => class.methods.push((*address, text)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Member {
    Constructor,
    Destructor,
    Method,
}

#[cfg(test)]
mod fuzz_regressions {
    use std::{collections::HashMap, path::Path};

    use crate::classes::{Abi, ClassModel, Data, Symbols};
    use crate::image::Image;

    #[test]
    fn a_type_info_at_the_top_of_the_address_space_is_skipped() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/classes/hier-gcc-O2");
        let image = Image::open(&path).unwrap();
        let mut data = Data::read(&image);
        data.bound.clear();
        data.bound.insert(u64::MAX - 7, super::CLASS.to_owned());
        let symbols = Symbols {
            data: HashMap::new(),
            imports: HashMap::new(),
            functions: Vec::new(),
        };
        let mut model = ClassModel::empty(&image);

        super::read(&image, &data, &symbols, &mut model);

        assert_eq!(model.abi, Abi::Itanium);
        assert!(model.classes.is_empty());
        assert!(
            model
                .partial_reasons
                .iter()
                .any(|reason| reason.contains("too close to the end of the address space")),
            "{:?}",
            model.partial_reasons
        );
    }
}

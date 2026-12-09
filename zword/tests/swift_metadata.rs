//! Swift reflection and runtime metadata on a synthetic Mach-O laid out by
//! hand from the Swift ABI (`docs/ABI/TypeMetadata.rst`,
//! `include/swift/ABI/Metadata.h`, `RemoteInspection/Records.h`). There is
//! no Swift binary in the local corpus and no Swift compiler on this host,
//! so these fixtures are the only check of the Swift section readers.
//! Expected values are the values written into the fixture.

#[path = "objc_builder.rs"]
mod objc_builder;

use objc_builder::*;
use zword::macho_meta::{MachoMeta, MetaStatus, PlainPointers};
use zword::swift;

fn a(offset: u64) -> u64 {
    BASE + offset
}

fn fixture() -> MachO {
    let mut m = MachO::new(CPU_TYPE_ARM64);
    m.section(
        "__TEXT",
        "__text",
        0x1000,
        0x100,
        S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
    );
    m.section("__TEXT", "__const", 0x2000, 0x200, 0);
    m.section("__TEXT", "__swift5_typeref", 0x2800, 0x70, 0);
    m.section("__TEXT", "__swift5_reflstr", 0x2900, 0xF, 0);
    m.section("__TEXT", "__swift5_fieldmd", 0x2A00, 0x6C, 0);
    m.section("__TEXT", "__swift5_types", 0x2B00, 0xC, 0);
    m.section("__TEXT", "__swift5_protos", 0x2B10, 4, 0);
    m.section("__TEXT", "__swift5_proto", 0x2B20, 4, 0);
    m.section("__TEXT", "__swift5_assocty", 0x2B30, 0x18, 0);
    m.section("__TEXT", "__swift5_builtin", 0x2B60, 20, 0);
    m.section("__TEXT", "__swift5_capture", 0x2B80, 0x10, 0);
    m.section("__TEXT", "__swift5_mpenum", 0x2BA0, 0xC, 0);
    m.section("__TEXT", "__swift5_acfuncs", 0x2BC0, 20, 0);
    m.section("__TEXT", "__swift5_entry", 0x2BE0, 4, 0);
    m.section("__TEXT", "__cstring", 0x2C00, 0x40, S_CSTRING_LITERALS);

    for (offset, text) in [
        (0x2C00, "main"),
        (0x2C08, "Point"),
        (0x2C10, "Shape"),
        (0x2C18, "Kind"),
        (0x2C20, "Element"),
        (0x2C28, "Drawable"),
        (0x2810, "So8NSObjectC"),
        (0x2820, "Si"),
        (0x2850, "Bi64_"),
        (0x2860, "yyc"),
        (0x2900, "x"),
        (0x2902, "y"),
        (0x2904, "origin"),
        (0x290B, "a"),
        (0x290D, "b"),
    ] {
        m.string(a(offset), text);
    }
    // Symbolic references: 0x01 and a 32-bit offset from the offset field.
    let symbolic = |m: &mut MachO, at: u64, target: u64| {
        m.bytes(a(at), &[0x01]);
        m.rel(a(at + 1), a(target));
    };
    symbolic(&mut m, 0x2800, 0x2010); // main.Point
    symbolic(&mut m, 0x2830, 0x2010); // main.Point
    symbolic(&mut m, 0x2838, 0x2040); // main.Shape
    symbolic(&mut m, 0x2840, 0x20C0); // main.Drawable

    // Module descriptor: flags (kind 0), parent, name.
    m.rel(a(0x2008), a(0x2C00));
    // Struct Point: flags (kind 17, unique), parent, name, access function,
    // fields, NumFields, FieldOffsetVectorOffset.
    m.u32(a(0x2010), 0x51);
    m.rel(a(0x2014), a(0x2000));
    m.rel(a(0x2018), a(0x2C08));
    m.rel(a(0x201C), a(0x1000));
    m.rel(a(0x2020), a(0x2A00));
    m.u32(a(0x2024), 2);
    m.u32(a(0x2028), 2);
    // Class Shape: kind 16 with HasVTable (bit 15) and HasOverrideTable
    // (bit 14) of the kind-specific flags (flags >> 16).
    let shape = 0x2040;
    m.u32(a(shape), 0xC000_0050);
    m.rel(a(shape + 4), a(0x2000));
    m.rel(a(shape + 8), a(0x2C10));
    m.rel(a(shape + 12), a(0x1010));
    m.rel(a(shape + 16), a(0x2A28));
    m.rel(a(shape + 20), a(0x2810)); // superclass mangled name
    m.u32(a(shape + 36), 1); // NumFields
    // VTable header (offset, size) then MethodDescriptors (flags, impl).
    m.u32(a(shape + 44), 10);
    m.u32(a(shape + 48), 2);
    m.u32(a(shape + 52), 0x10); // method, instance
    m.rel(a(shape + 56), a(0x1020));
    m.u32(a(shape + 60), 0x12); // getter, instance
    m.rel(a(shape + 64), a(0x1030));
    // Override table: count, then (class, method, impl).
    m.u32(a(shape + 68), 1);
    m.rel(a(shape + 72), a(shape));
    m.rel(a(shape + 76), a(shape + 52));
    m.rel(a(shape + 80), a(0x1040));
    // Enum Kind.
    m.u32(a(0x20A0), 0x52);
    m.rel(a(0x20A4), a(0x2000));
    m.rel(a(0x20A8), a(0x2C18));
    m.rel(a(0x20AC), a(0x1050));
    m.rel(a(0x20B0), a(0x2A44));
    m.u32(a(0x20B8), 2); // NumEmptyCases
    // Protocol Drawable: flags (kind 3), parent, name, requirements in
    // signature, requirements, associated type names.
    m.u32(a(0x20C0), 0x43);
    m.rel(a(0x20C4), a(0x2000));
    m.rel(a(0x20C8), a(0x2C28));
    m.u32(a(0x20D0), 1);
    m.rel(a(0x20D4), a(0x2C20));
    // Conformance Point : Drawable (direct type descriptor).
    m.rel(a(0x2100), a(0x20C0));
    m.rel(a(0x2104), a(0x2010));
    m.rel(a(0x2108), a(0x2180));
    m.u32(a(0x210C), 0);

    // Field descriptors: type name, superclass, kind, record size, count.
    let descriptor = |m: &mut MachO, at: u64, name: u64, kind: u16, count: u32| {
        if name != 0 {
            m.rel(a(at), a(name));
        }
        m.u16(a(at + 8), kind);
        m.u16(a(at + 10), 12);
        m.u32(a(at + 12), count);
    };
    let record = |m: &mut MachO, at: u64, flags: u32, ty: u64, name: u64| {
        m.u32(a(at), flags);
        if ty != 0 {
            m.rel(a(at + 4), a(ty));
        }
        m.rel(a(at + 8), a(name));
    };
    descriptor(&mut m, 0x2A00, 0x2800, 0, 2);
    record(&mut m, 0x2A10, 2, 0x2820, 0x2900);
    record(&mut m, 0x2A1C, 2, 0x2820, 0x2902);
    descriptor(&mut m, 0x2A28, 0x2838, 1, 1);
    record(&mut m, 0x2A38, 0, 0x2830, 0x2904);
    descriptor(&mut m, 0x2A44, 0, 2, 2);
    record(&mut m, 0x2A54, 0, 0, 0x290B);
    record(&mut m, 0x2A60, 0, 0, 0x290D);

    // __swift5_types, __swift5_protos, __swift5_proto.
    m.rel(a(0x2B00), a(0x2010));
    m.rel(a(0x2B04), a(0x2040));
    m.rel(a(0x2B08), a(0x20A0));
    m.rel(a(0x2B10), a(0x20C0));
    m.rel(a(0x2B20), a(0x2100));
    // Associated types: conforming type, protocol, count, record size,
    // then (name, substituted type).
    m.rel(a(0x2B30), a(0x2800));
    m.rel(a(0x2B34), a(0x2840));
    m.u32(a(0x2B38), 1);
    m.u32(a(0x2B3C), 8);
    m.rel(a(0x2B40), a(0x2C20));
    m.rel(a(0x2B44), a(0x2820));
    // Builtin: name, size, alignment and flags (bitwise takable), stride,
    // extra inhabitants.
    m.rel(a(0x2B60), a(0x2850));
    m.u32(a(0x2B64), 8);
    m.u32(a(0x2B68), 8 | 1 << 16);
    m.u32(a(0x2B6C), 8);
    // Capture: one capture type.
    m.u32(a(0x2B80), 1);
    m.rel(a(0x2B8C), a(0x2820));
    // Multi-payload enum: name, then contents of two words.
    m.rel(a(0x2BA0), a(0x2838));
    m.u32(a(0x2BA4), 2 << 16);
    // Accessible function: name, environment, type, function, flags.
    m.rel(a(0x2BC8), a(0x2860));
    m.rel(a(0x2BCC), a(0x1060));
    // Entry point.
    m.rel(a(0x2BE0), a(0x1070));
    m
}

fn parsed(m: &MachO) -> swift::SwiftMetadata {
    let meta = MachoMeta::from_file_bytes(&m.finish()).expect("fixture parses");
    swift::parse(&meta, &PlainPointers { meta: &meta })
}

#[test]
fn nominal_types_fields_and_symbolic_references() {
    let swift = parsed(&fixture());
    assert_eq!(
        swift.status,
        Some(MetaStatus::Complete),
        "{:?}",
        swift.warnings
    );
    assert_eq!(swift.types.len(), 3);
    let point = &swift.types[0];
    assert_eq!(point.kind, "struct");
    assert_eq!(point.qualified_name.as_deref(), Some("main.Point"));
    assert_eq!(point.access_function, Some(a(0x1000)));
    let fields: Vec<_> = point
        .fields
        .iter()
        .map(|f| {
            (
                f.name.as_str(),
                f.type_name.as_ref().and_then(|t| t.demangled.as_deref()),
                f.is_var,
            )
        })
        .collect();
    assert_eq!(
        fields,
        [
            ("x", Some("Swift.Int"), true),
            ("y", Some("Swift.Int"), true)
        ]
    );

    let shape = &swift.types[1];
    assert_eq!(shape.kind, "class");
    assert_eq!(shape.status, MetaStatus::Complete, "{:?}", shape.problems);
    assert_eq!(
        shape
            .superclass
            .as_ref()
            .and_then(|t| t.demangled.as_deref()),
        Some("__C.NSObject")
    );
    // The field type is a symbolic reference to Point's descriptor.
    let origin = &shape.fields[0];
    assert_eq!(origin.name, "origin");
    assert!(!origin.is_var);
    assert_eq!(
        origin.type_name.as_ref().unwrap().demangled.as_deref(),
        Some("main.Point")
    );
    assert!(
        origin
            .type_name
            .as_ref()
            .unwrap()
            .mangled
            .starts_with("\\x01{")
    );

    let kind = &swift.types[2];
    assert_eq!(kind.kind, "enum");
    let cases: Vec<_> = kind
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f.type_name.is_none()))
        .collect();
    assert_eq!(cases, [("a", true), ("b", true)]);
}

#[test]
fn class_vtable_and_override_table() {
    let swift = parsed(&fixture());
    let shape = &swift.types[1];
    let vtable: Vec<_> = shape
        .vtable
        .iter()
        .map(|m| (m.kind, m.instance, m.implementation))
        .collect();
    assert_eq!(
        vtable,
        [
            ("method", true, Some(a(0x1020))),
            ("getter", true, Some(a(0x1030)))
        ]
    );
    assert_eq!(shape.overrides.len(), 1);
    assert_eq!(shape.overrides[0].class.as_deref(), Some("main.Shape"));
    assert_eq!(shape.overrides[0].method, Some(a(0x2040 + 52)));
    assert_eq!(shape.overrides[0].implementation, Some(a(0x1040)));
}

#[test]
fn protocols_conformances_and_other_records() {
    let swift = parsed(&fixture());
    assert_eq!(swift.protocols.len(), 1);
    assert_eq!(
        swift.protocols[0].qualified_name.as_deref(),
        Some("main.Drawable")
    );
    assert_eq!(swift.protocols[0].requirements, 1);
    assert_eq!(swift.protocols[0].associated_types, ["Element"]);

    let conformance = &swift.conformances[0];
    assert_eq!(conformance.protocol.as_deref(), Some("main.Drawable"));
    assert_eq!(conformance.conforming_type.as_deref(), Some("main.Point"));
    assert_eq!(conformance.type_reference, "direct_type_descriptor");
    assert_eq!(conformance.witness_table, Some(a(0x2180)));

    let assoc = &swift.associated_types[0];
    assert_eq!(
        assoc.conforming_type.as_ref().unwrap().demangled.as_deref(),
        Some("main.Point")
    );
    assert_eq!(
        assoc.protocol.as_ref().unwrap().demangled.as_deref(),
        Some("main.Drawable")
    );
    assert_eq!(assoc.types[0].0, "Element");
    assert_eq!(
        assoc.types[0].1.as_ref().unwrap().demangled.as_deref(),
        Some("Swift.Int")
    );

    let builtin = &swift.builtin_types[0];
    assert_eq!(
        builtin.type_name.as_ref().unwrap().demangled.as_deref(),
        Some("Builtin.Int64")
    );
    assert_eq!((builtin.size, builtin.alignment, builtin.stride), (8, 8, 8));
    assert!(builtin.bitwise_takable);

    assert_eq!(
        swift.captures[0].captures[0]
            .as_ref()
            .unwrap()
            .demangled
            .as_deref(),
        Some("Swift.Int")
    );
    assert_eq!(swift.multi_payload_enums[0].size_words, 2);
    assert_eq!(swift.accessible_functions[0].function, Some(a(0x1060)));
    assert_eq!(
        swift.accessible_functions[0]
            .function_type
            .as_ref()
            .unwrap()
            .demangled
            .as_deref(),
        Some("() -> ()")
    );
    assert_eq!(swift.entry_point, Some(a(0x1070)));
    assert_eq!(swift.other_field_descriptors, 0);
    // Mangled names in __swift5_typeref: 4 symbolic, 4 plain.
    assert_eq!(swift.typeref_names, 8);
    assert_eq!(swift.reflection_strings, 5);
}

#[test]
fn named_functions_come_from_accessors_and_entry() {
    let swift = parsed(&fixture());
    let named: Vec<_> = swift.named_functions();
    let expected = [
        (
            a(0x1000),
            "type metadata accessor for main.Point".to_owned(),
        ),
        (
            a(0x1010),
            "type metadata accessor for main.Shape".to_owned(),
        ),
        (a(0x1050), "type metadata accessor for main.Kind".to_owned()),
        (a(0x1070), "main".to_owned()),
    ];
    assert_eq!(named, expected);
}

/// Security review H1: an extension descriptor whose extended-type name is a
/// symbolic reference back to the extension. Each resolution used to start a
/// new parent walk at depth 0, so the cycle ran until the stack ended (this
/// test aborted the test process before the fix). It now stops after
/// `MAX_SYMBOLIC_NESTING` re-entries and says so.
#[test]
fn extension_naming_itself_stops_at_the_nesting_limit() {
    let mut m = fixture();
    let extension = 0x2140;
    m.u32(a(extension), 0x01);
    m.rel(a(extension + 4), a(0x2000));
    m.rel(a(extension + 8), a(0x2868));
    m.bytes(a(0x2868), &[0x01]);
    m.rel(a(0x2869), a(extension));
    // Point's parent is the extension.
    m.rel(a(0x2014), a(extension));
    let swift = parsed(&m);
    assert_eq!(swift.status, Some(MetaStatus::Partial));
    assert!(
        swift
            .warnings
            .iter()
            .any(|warning| warning.contains("symbolic references were not resolved")),
        "{:?}",
        swift.warnings
    );
    let name = swift.types[0].qualified_name.as_deref().unwrap_or("");
    assert!(name.ends_with("Point"), "{name}");
    // The other records still read.
    assert_eq!(swift.types.len(), 3);
    assert_eq!(swift.types[2].name.as_deref(), Some("Kind"));
}

/// A name whose 800 references each resolve to an extension that names the
/// same 800-reference name: the step budget bounds the fan-out.
#[test]
fn symbolic_reference_fan_out_is_bounded() {
    let mut m = fixture();
    m.section("__TEXT", "__swift5_big", 0x4000, 0x1000, 0);
    let extension = 0x2140;
    m.u32(a(extension), 0x01);
    m.rel(a(extension + 8), a(0x4000));
    // A tuple-free run of symbolic references; whether it demangles is not
    // the point, only that every reference is offered to the resolver.
    for index in 0..800u64 {
        m.bytes(a(0x4000 + index * 5), &[0x01]);
        m.rel(a(0x4001 + index * 5), a(extension));
    }
    m.rel(a(0x2014), a(extension));
    let started = std::time::Instant::now();
    let swift = parsed(&m);
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    assert_eq!(swift.types.len(), 3);
}

#[test]
fn hostile_swift_records_are_bounded() {
    let mut m = fixture();
    // Field count 2^32 - 1 in Point's descriptor.
    m.u32(a(0x2A0C), u32::MAX);
    // A __swift5_types entry pointing outside every section.
    m.rel(a(0x2B08), a(0xF000));
    // The module's parent is itself: the parent walk must stop.
    m.rel(a(0x2004), a(0x2000));
    // Vtable size 2^32 - 1.
    m.u32(a(0x2040 + 48), u32::MAX);
    let swift = parsed(&m);
    assert_eq!(swift.status, Some(MetaStatus::Partial));
    assert_eq!(swift.types[0].status, MetaStatus::Partial);
    assert!(swift.types[0].fields.is_empty());
    assert!(swift.types[1].vtable.is_empty());
    assert_eq!(swift.types[2].status, MetaStatus::Failed);
}

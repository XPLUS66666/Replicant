//! Swift demangler productions. Every expected text is derived by hand
//! from `docs/ABI/Mangling.rst` (grammar) and the reference demangler's
//! printing conventions (`module.Type`, `name(labels: types) -> result`,
//! `X.getter : T`, "protocol witness for ... in conformance ..."), not
//! from this implementation's output.

use zword::demangle_swift::{Demangled, demangle, demangle_type, is_swift_symbol};

fn full(symbol: &str) -> String {
    match demangle(symbol) {
        Demangled::Full(text) => text,
        other => panic!("{symbol}: {other:?}"),
    }
}

#[test]
fn prefixes_and_non_swift_names() {
    assert!(is_swift_symbol("$s4main3FooCMa"));
    assert!(is_swift_symbol("_$s4main3FooCMa"));
    assert!(is_swift_symbol("$S4main3FooCMa"));
    assert!(is_swift_symbol("_T04main3FooCMa"));
    assert!(!is_swift_symbol("_main"));
    assert!(!is_swift_symbol("_ZN3foo3barEv"));
    assert_eq!(demangle("_objc_msgSend"), Demangled::NotSwift);
    // `4main` module, `3Foo` identifier, `C` class, `Ma` accessor.
    for symbol in [
        "$s4main3FooCMa",
        "_$s4main3FooCMa",
        "$S4main3FooCMa",
        "_T04main3FooCMa",
    ] {
        assert_eq!(full(symbol), "type metadata accessor for main.Foo");
    }
}

#[test]
fn functions_labels_and_tuples() {
    // Result `y` (()), parameters `y` (()): no label list for no parameters.
    assert_eq!(full("$s4main5helloyyF"), "main.hello() -> ()");
    // `y` = no labels; `S2i` = Int twice (result, first parameter); `_`
    // marks the first tuple element; `Si` second parameter; `t` tuple.
    assert_eq!(
        full("$s4main3addyS2i_SitF"),
        "main.add(Swift.Int, Swift.Int) -> Swift.Int"
    );
    // Labels `1x` and `1y` follow the name.
    assert_eq!(
        full("$s4main3add1x1yS2i_SitF"),
        "main.add(x: Swift.Int, y: Swift.Int) -> Swift.Int"
    );
    // `_` stands for an unlabeled parameter among labeled ones.
    assert_eq!(
        full("$s4main3add_1yS2i_SitF"),
        "main.add(_: Swift.Int, y: Swift.Int) -> Swift.Int"
    );
    // `K` throws.
    assert_eq!(full("$s4main3fooyyKF"), "main.foo() throws -> ()");
    // A method in a class context.
    assert_eq!(full("$s4main3FooC3baryyF"), "main.Foo.bar() -> ()");
}

#[test]
fn substitutions_and_word_substitutions() {
    // Substitutions: 0 `main`, 1 `Foo`, 2 the class type; `AC` = 2.
    assert_eq!(
        full("$s4main3FooCACycfC"),
        "main.Foo.__allocating_init() -> main.Foo"
    );
    assert_eq!(
        full("$s4main3FooC1xACSicfc"),
        "main.Foo.init(x: Swift.Int) -> main.Foo"
    );
    // Words so far: main, My, View, Control. `0` starts an identifier with
    // word substitutions: `c` = View, `B` = My (last word), `0` ends it.
    assert_eq!(
        full("$s4main13MyViewControlC0cB0VMn"),
        "nominal type descriptor for main.MyViewControl.ViewMy"
    );
}

#[test]
fn generics_and_standard_types() {
    // `SaySiG` = Array<Int>; result first, then `y` (no parameters).
    assert_eq!(
        full("$s4main3fooSaySiGyF"),
        "main.foo() -> Swift.Array<Swift.Int>"
    );
    // `xx` = τ_0_0 result and parameter; `l` = one generic parameter.
    assert_eq!(full("$s4main8identityyxxlF"), "main.identity<A>(A) -> A");
    // `SQRz` = τ_0_0 conforms to Equatable.
    assert_eq!(
        full("$s4main8identityyxxSQRzlF"),
        "main.identity<A where A: Swift.Equatable>(A) -> A"
    );
    // `Sg` = Optional sugar; `p` = the variable itself.
    assert_eq!(
        full("$s4main1xSiSgvp"),
        "main.x : Swift.Optional<Swift.Int>"
    );
}

#[test]
fn accessors_static_and_special_members() {
    assert_eq!(
        full("$s4main3FooC3barSivg"),
        "main.Foo.bar.getter : Swift.Int"
    );
    assert_eq!(
        full("$s4main3FooC3barSivs"),
        "main.Foo.bar.setter : Swift.Int"
    );
    assert_eq!(
        full("$s4main3FooC3barSivM"),
        "main.Foo.bar.modify : Swift.Int"
    );
    assert_eq!(
        full("$s4main3FooV3barSivgZ"),
        "static main.Foo.bar.getter : Swift.Int"
    );
    assert_eq!(full("$s4main3FooCfD"), "main.Foo.__deallocating_deinit");
    assert_eq!(full("$s4main3FooCfd"), "main.Foo.deinit");
    assert_eq!(
        full("$s4main3fooyyFyycfU_"),
        "closure #1 () -> () in main.foo() -> ()"
    );
    assert_eq!(full("$s4main3foo4_ABCLLyyF"), "main.(foo in _ABC)() -> ()");
}

#[test]
fn thunks_witnesses_and_metadata() {
    assert_eq!(full("$s4main3FooC3baryyFTo"), "@objc main.Foo.bar() -> ()");
    assert_eq!(
        full("$s4main3FooC3baryyFTj"),
        "dispatch thunk of main.Foo.bar() -> ()"
    );
    assert_eq!(
        full("$s4main3FooC3baryyFTq"),
        "method descriptor for main.Foo.bar() -> ()"
    );
    assert_eq!(
        full("$s4main3FooVAA1PAAMc"),
        "protocol conformance descriptor for main.Foo : main.P in main"
    );
    // `A2a` pushes `main` twice, `D` is the `P` identifier.
    assert_eq!(
        full("$s4main3FooVAA1PA2aDP3baryyFTW"),
        "protocol witness for main.P.bar() -> () in conformance main.Foo : main.P in main"
    );
    assert_eq!(full("$s4main1PMp"), "protocol descriptor for main.P");
    assert_eq!(
        full("$s4main3FooCMn"),
        "nominal type descriptor for main.Foo"
    );
    assert_eq!(full("$s4main3FooCMm"), "metaclass for main.Foo");
    assert_eq!(full("$s4main3FooVWV"), "value witness table for main.Foo");
    assert_eq!(
        full("$s4main3FooC3barSivpWvd"),
        "direct field offset for main.Foo.bar : Swift.Int"
    );
    assert_eq!(
        full("$s4main5helloyyF.cold.1"),
        "main.hello() -> () with unmangled suffix \".cold.1\""
    );
}

#[test]
fn unknown_productions_are_partial_never_wrong() {
    for symbol in [
        "$s4main3fooyyFTR",   // reabstraction thunk
        "$s4main3fooyyFTY0_", // async suspend resume partial function
        "$s4mainQ",           // unknown operator
        "$s4main3FooC9",      // truncated identifier
        "$s00Foo",            // punycode
        "$sA",                // unterminated substitution
        "$s4main3FooCAZ",     // substitution out of range
    ] {
        match demangle(symbol) {
            Demangled::Partial { raw, reason } => {
                assert_eq!(raw, symbol);
                assert!(!reason.is_empty());
            }
            other => panic!("{symbol}: expected partial, got {other:?}"),
        }
    }
}

#[test]
fn reflection_type_names() {
    let text = |bytes: &[u8]| demangle_type(bytes, 0x1000, None).text().map(str::to_owned);
    assert_eq!(text(b"Si").as_deref(), Some("Swift.Int"));
    assert_eq!(
        text(b"SaySSG").as_deref(),
        Some("Swift.Array<Swift.String>")
    );
    assert_eq!(
        text(b"SDySSSiG").as_deref(),
        Some("Swift.Dictionary<Swift.String, Swift.Int>")
    );
    assert_eq!(text(b"So8NSObjectC").as_deref(), Some("__C.NSObject"));
    assert_eq!(text(b"Bi64_").as_deref(), Some("Builtin.Int64"));
    assert_eq!(text(b"Bo").as_deref(), Some("Builtin.NativeObject"));
    assert_eq!(text(b"yp").as_deref(), Some("Any"));
    assert_eq!(
        text(b"Si_SSt").as_deref(),
        Some("(Swift.Int, Swift.String)")
    );
    assert_eq!(text(b"SiSg").as_deref(), Some("Swift.Optional<Swift.Int>"));
    // A direct symbolic reference: 0x01 then a 32-bit offset from the
    // offset field (at 0x1001) to a context descriptor at 0x1101.
    let mut bytes = vec![0x01];
    bytes.extend_from_slice(&0x100_i32.to_le_bytes());
    let resolver =
        |kind: u8, target: u64| (kind == 1 && target == 0x1101).then(|| "main.Point".to_owned());
    assert_eq!(
        demangle_type(&bytes, 0x1000, Some(&resolver)).text(),
        Some("main.Point")
    );
    // Optional of the symbolic type: `\x01....Sg`.
    let mut optional = bytes.clone();
    optional.extend_from_slice(b"Sg");
    assert_eq!(
        demangle_type(&optional, 0x1000, Some(&resolver)).text(),
        Some("Swift.Optional<main.Point>")
    );
    // Unresolvable reference: partial, not a guess.
    assert!(matches!(
        demangle_type(&bytes, 0x2000, Some(&resolver)),
        Demangled::Partial { .. }
    ));
    assert!(matches!(
        demangle_type(&bytes, 0x1000, None),
        Demangled::Partial { .. }
    ));
}

#[test]
fn hostile_names_are_bounded() {
    // Deep nesting, huge repeat counts and lengths stay bounded.
    let deep = format!("$s{}", "Sa".repeat(3000));
    assert!(matches!(demangle(&deep), Demangled::Partial { .. }));
    assert!(matches!(
        demangle("$s99999999999999999999999main"),
        Demangled::Partial { .. }
    ));
    assert!(matches!(demangle("$sS99999Si"), Demangled::Partial { .. }));
    let long = format!("$s{}", "A".repeat(10_000));
    assert!(matches!(demangle(&long), Demangled::Partial { .. }));
}

/// Review fix: `N` alone is "type metadata" (Mangling.rst `global ::= type
/// 'N'`); `MN` is the noncanonical specialized generic type metadata
/// (Demangler.cpp `NoncanonicalSpecializedGenericTypeMetadata`), not plain
/// type metadata.
#[test]
fn type_metadata_and_noncanonical_specialized_metadata() {
    assert_eq!(full("$s4main3FooCN"), "type metadata for main.Foo");
    assert_eq!(full("$sSiN"), "type metadata for Swift.Int");
    assert_eq!(
        full("$sSaySiGMN"),
        "noncanonical specialized generic type metadata for Swift.Array<Swift.Int>"
    );
}

/// Productions met on the iOS 27 dyld shared cache (libswiftCore,
/// SwiftUI, Foundation): operators, value witnesses, nested generic
/// arguments, concurrency standard types, lazy witness tables, merged
/// functions, generic signatures with counts and dependent members.
#[test]
fn productions_from_real_cache_symbols() {
    // `1p` + `oi`: the identifier `p` spells `+`, an infix operator.
    assert_eq!(
        full("$sSi1poiyS2i_SitFZ"),
        "static Swift.Int.+ infix(Swift.Int, Swift.Int) -> Swift.Int"
    );
    // `w` `et`: getEnumTagSinglePayload of `SA`.
    assert_eq!(
        full("$sSAwet"),
        "getEnumTagSinglePayload value witness for Swift.AutoreleasingUnsafeMutablePointer"
    );
    // `Tm`: a merged function.
    assert_eq!(
        full("$sSAwetTm"),
        "merged getEnumTagSinglePayload value witness for Swift.AutoreleasingUnsafeMutablePointer"
    );
    // Two argument lists: `y` x q_ `_` (Dictionary's), then an empty one (Index's).
    assert_eq!(
        full("$sSD10startIndexSD0B0Vyxq__Gvg"),
        "Swift.Dictionary.startIndex.getter : Swift.Dictionary<A, B>.Index"
    );
    // `Sc` `T`: concurrency standard types print in module Swift.
    assert_eq!(full("$sScTMn"), "nominal type descriptor for Swift.Task");
    // `Wl`: type, then its conformance.
    assert_eq!(
        full("$s10Accelerate10QuadratureV5ErrorOAEsAdAWl"),
        "lazy protocol witness table accessor for type Accelerate.Quadrature.Error and conformance Accelerate.Quadrature.Error : Swift.Error in Accelerate"
    );
    // `Qz`: the associated type `Element` of the first generic parameter.
    assert_eq!(
        demangle_type(b"7ElementQz", 0, None),
        Demangled::Full("A.Element".into())
    );
    // `r__l`: one parameter at depths 0 and 1, with `Rz` (A: Hashable).
    assert_eq!(
        demangle_type(b"SHRzr__lxu", 0, None),
        Demangled::Full("<A, A1 where A: Swift.Hashable> A".into())
    );
}

/// Security review L2: nodes are built bottom-up, so a long postfix name
/// chains thousands of them, and the tree was then walked and dropped
/// recursively on the caller's stack. A tree higher than 256 levels is
/// refused while it is built. `Sg` wraps the type before it in `Optional`.
#[test]
fn deeply_nested_names_are_refused_while_they_are_built() {
    assert_eq!(
        demangle_type(b"SiSgSg", 0, None),
        Demangled::Full("Swift.Optional<Swift.Optional<Swift.Int>>".into())
    );
    let mut deep = b"Si".to_vec();
    for _ in 0..2000 {
        deep.extend(b"Sg");
    }
    // On a thread with a small stack: the refusal must not depend on depth.
    let result = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || demangle_type(&deep, 0, None))
        .unwrap()
        .join()
        .expect("no stack overflow");
    assert!(!matches!(result, Demangled::Full(_)), "{result:?}");
}

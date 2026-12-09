//! Printing of Objective-C message sends in the native pipeline. The
//! System V AMD64 convention passes the receiver in RDI and the selector in
//! RSI; `objc_msgSend(id self, SEL op, ...)` (objc/message.h) takes them in
//! that order. A selector loaded from a selector reference slot prints as
//! the selector's string literal.

use crate::decompile::calls::{Callee, CalleeSource, Prototype};
use crate::decompile::emit::tests::{side, text};
use crate::decompile::ssa_build::tests::{
    absolute, constant, instruction, load, straight_line, write,
};
use crate::ir::{CallConvention, ControlTarget, Effect, FunctionIr, LiftStatus};

/// objc_msgSend bound to slot 0x5000, a selector reference at 0x6000 that
/// holds `initWithFoo:`.
struct Image;

impl CalleeSource for Image {
    fn slot_name(&self, slot: u64) -> Option<String> {
        match slot {
            0x5000 => Some("objc_msgSend".to_owned()),
            0x5008 => Some("objc_retain".to_owned()),
            0x5010 => Some("objc_msgSend_stret".to_owned()),
            _ => None,
        }
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        // objc_msgSend(id, SEL, ...) with one extra argument at this send:
        // three integer parameters.
        matches!(callee, Callee::Slot(0x5000)).then_some(Prototype {
            parameters: 3,
            variadic: false,
            row: 1,
        })
    }

    fn objc_selector(&self, slot: u64) -> Option<String> {
        match slot {
            0x6000 => Some("initWithFoo:".to_owned()),
            // A selector with a quote, a backslash, a question mark and a
            // non-ASCII letter (U+00E9, UTF-8 0xc3 0xa9).
            0x6008 => Some("a\"b\\c?\u{e9}:".to_owned()),
            _ => None,
        }
    }

    fn objc_class_ref(&self, slot: u64) -> Option<String> {
        (slot == 0x6800).then(|| "NSData".to_owned())
    }
}

fn send(selector_slot: u64, callee_slot: u64) -> FunctionIr {
    send_from(constant(0x7000), selector_slot, callee_slot)
}

fn send_from(receiver: crate::ir::Value, selector_slot: u64, callee_slot: u64) -> FunctionIr {
    let effects = vec![
        write("rdi", receiver),
        write("rsi", load(absolute(selector_slot))),
        write("rdx", constant(5)),
        Effect::AbiCall {
            target: ControlTarget::Indirect {
                value: load(absolute(callee_slot)),
            },
            convention: CallConvention::SysvAmd64,
            link_address: None,
            go_evidence: None,
        },
        Effect::Return { stack_pop_bytes: 0 },
    ];
    straight_line(
        effects
            .into_iter()
            .enumerate()
            .map(|(index, effect)| {
                let status = match effect {
                    Effect::AbiCall { .. } => LiftStatus::Partial,
                    _ => LiftStatus::Exact,
                };
                instruction(0x1000 + index as u64, status, vec![effect])
            })
            .collect(),
    )
}

fn emit(ir: FunctionIr) -> crate::decompile::pipeline::Output {
    let options = crate::decompile::ssa_build::BuildOptions {
        call_results: true,
        ..Default::default()
    };
    crate::decompile::pipeline::native(
        ir,
        Some(side("macho", "x86_64")),
        crate::decompile::profile::native(),
        &options,
        &Image,
    )
}

#[test]
fn a_send_with_a_known_selector_reference_prints_the_selector() {
    let output = emit(send(0x6000, 0x5000));
    let printed = text(&output);
    assert!(
        printed.contains("objc_msgSend(0x7000, \"initWithFoo:\", 5)"),
        "{printed}"
    );
    let call = &output.emitted.as_ref().unwrap().calls.calls[0];
    assert_eq!(call.selector.as_deref(), Some("initWithFoo:"));
}

#[test]
fn unknown_slots_and_other_callees_keep_the_loaded_value() {
    // The selector slot is not a known selector reference.
    let printed = text(&emit(send(0x6100, 0x5000)));
    assert!(!printed.contains("initWithFoo"), "{printed}");
    assert!(printed.contains("objc_msgSend("), "{printed}");
    // A callee that is not a message send: the second argument is printed
    // as loaded, even from a selector reference.
    let output = emit(send(0x6000, 0x5008));
    let printed = text(&output);
    assert!(!printed.contains("\"initWithFoo:\""), "{printed}");
    assert_eq!(
        output.emitted.as_ref().unwrap().calls.calls[0].selector,
        None
    );
}

#[test]
fn a_class_reference_argument_names_its_class() {
    // objc_msgSend(*(class ref NSData), "initWithFoo:", 5)
    let output = emit(send_from(load(absolute(0x6800)), 0x6000, 0x5000));
    let printed = text(&output);
    assert!(
        printed.contains("objc_msgSend(*(uint64_t*)0x6800 /* NSData */, \"initWithFoo:\", 5)"),
        "{printed}"
    );
    let call = &output.emitted.as_ref().unwrap().calls.calls[0];
    assert_eq!(call.arg_classes, [(0, "NSData".to_owned())]);
}

#[test]
fn struct_return_sends_are_not_rewritten() {
    // objc_msgSend_stret(void *stret, id self, SEL op, ...): on x86-64 RDI
    // holds the struct return pointer and the selector is in RDX, so RSI
    // (here loaded from a selector reference) is the receiver.
    let output = emit(send(0x6000, 0x5010));
    let printed = text(&output);
    assert!(!printed.contains("\"initWithFoo:\""), "{printed}");
    assert_eq!(
        output.emitted.as_ref().unwrap().calls.calls[0].selector,
        None
    );
}

#[test]
fn selector_literals_are_c_string_literals() {
    // C11 6.4.4.4 escapes: `\"`, `\\`, `\?`, and octal for other bytes;
    // U+00E9 is UTF-8 0xc3 0xa9, octal 303 251.
    let printed = text(&emit(send(0x6008, 0x5000)));
    assert!(
        printed.contains(r#"objc_msgSend(0x7000, "a\"b\\c\?\303\251:", 5)"#),
        "{printed}"
    );
    assert_eq!(
        crate::decompile::emit_text::c_string_literal("init"),
        "\"init\""
    );
}

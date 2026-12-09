//! A variable is never named before the text declares it. GNU tar 1.35's
//! function at 0x16770 printed `if (v38 == 0)` under a label that a jump
//! reaches, ahead of the block that declared and assigned `uint64_t v38`:
//! C rejects the read (`use of undeclared identifier`). Such a variable is
//! now declared after the header. The rule checked here is C's: an
//! identifier is usable only after its declaration in the text. The random
//! programs below do not reproduce tar's layout (they pass with and without
//! the fix); they guard the rule, and the tar function is checked by the
//! native replay of the gate, where its text now compiles.

use crate::decompile::dom::tests::Rng;
use crate::decompile::emit::tests::{run, side, text};
use crate::decompile::ssa_build::tests::Generator;

/// Every `vN` of the text appears first on a line that declares it: a line
/// starting with a type followed by the variable, or the list of
/// variables declared after the header.
fn assert_declared_before_use(name: &str, text: &str) {
    let mut declared: Vec<String> = Vec::new();
    for line in text
        .lines()
        .skip_while(|line| line.starts_with("//"))
        .skip(1)
    {
        let body = line.trim();
        let words: Vec<&str> = body
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|word| !word.is_empty())
            .collect();
        let is_type = |word: &str| {
            word == "bool"
                || word == "flags_t"
                || (word.starts_with("uint") && word.ends_with("_t"))
        };
        let is_variable = |word: &str| {
            word.len() > 1 && word.starts_with('v') && word[1..].bytes().all(|b| b.is_ascii_digit())
        };
        if words.len() >= 2
            && is_type(words[0])
            && is_variable(words[1])
            && body.starts_with(words[0])
        {
            if body.contains('=') {
                declared.push(words[1].to_owned());
            } else {
                declared.extend(
                    words[1..]
                        .iter()
                        .filter(|w| is_variable(w))
                        .map(|w| (*w).to_owned()),
                );
            }
        }
        for word in words.iter().filter(|word| is_variable(word)) {
            assert!(
                declared.iter().any(|known| known == word),
                "{name}: {word} is named before its declaration in {body:?}\n{text}"
            );
        }
    }
}

#[test]
fn random_programs_never_name_a_variable_before_declaring_it() {
    let mut checked = 0;
    let mut with_goto = 0;
    for seed in [0x0d1e_c1a7_u64, 0x7a12_16770, 0x5eed_0006] {
        let mut generator = Generator { rng: Rng(seed) };
        for round in 0..600 {
            let ir = generator.function();
            let output = run(&ir, Some(side("elf", "x86_64")));
            if output.emitted.is_some() {
                let printed = text(&output);
                with_goto += usize::from(printed.contains("goto "));
                assert_declared_before_use(&format!("seed {seed:#x} round {round}"), &printed);
                checked += 1;
            }
        }
    }
    assert!(checked > 1000, "{checked}");
    // The programs exercise jumps the structurer cannot nest.
    assert!(with_goto > 0, "no program printed a goto");
}

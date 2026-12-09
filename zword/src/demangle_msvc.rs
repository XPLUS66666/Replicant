//! Qualified names of Microsoft Visual C++ decorated symbols.
//!
//! A decorated name such as `?Release@CFoo@@UEAAKXZ` spells the qualified
//! name `CFoo::Release` followed by an encoding of the function's type. Only
//! the qualified name is decoded here, in the spirit of the `itanium_name_only`
//! scheme of [`crate::symbols::demangle`]: the type encoding after the name is
//! not read, and a name whose scope cannot be read without decoding types
//! (template arguments, nested decorated names) is left alone.
//!
//! The grammar followed is the one the LLVM MicrosoftDemangle implementation
//! and Microsoft's `undname` agree on for the parts read here:
//!
//! ```text
//! decorated   := '?' unqualified scope* '@' type-encoding
//! unqualified := special | fragment | back-reference
//! special     := '?' operator-code        (only as the first name)
//! fragment    := identifier '@'
//! scope       := fragment | back-reference | '?A' anonymous-namespace
//! back-ref    := digit                    (one of the first ten fragments)
//! ```
//!
//! The work is linear in the input and bounded: names longer than
//! [`MAX_INPUT_BYTES`] or with more than [`MAX_PARTS`] scope parts are not
//! decoded, and the output is built from at most that many borrowed parts.

/// Longest decorated name decoded.
pub const MAX_INPUT_BYTES: usize = 1024;
/// Most name parts (the name and its scopes) decoded.
pub const MAX_PARTS: usize = 32;

/// The scheme name reported with a decoded name.
pub const SCHEME: &str = "msvc_name_only";

/// What the first name of a decorated symbol is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Special {
    Constructor,
    Destructor,
    Named(&'static str),
}

/// The special names of `?<code>` and `?_<code>` that a function can carry.
fn special(code: &[u8]) -> Option<(Special, usize)> {
    let named = |name| Some((Special::Named(name), 0));
    let (value, length) = match code {
        [b'0', ..] => (Some((Special::Constructor, 0)), 1),
        [b'1', ..] => (Some((Special::Destructor, 0)), 1),
        [b'2', ..] => (named("operator_new"), 1),
        [b'3', ..] => (named("operator_delete"), 1),
        [b'4', ..] => (named("operator_assign"), 1),
        [b'5', ..] => (named("operator_shift_right"), 1),
        [b'6', ..] => (named("operator_shift_left"), 1),
        [b'7', ..] => (named("operator_not"), 1),
        [b'8', ..] => (named("operator_equal"), 1),
        [b'9', ..] => (named("operator_not_equal"), 1),
        [b'A', ..] => (named("operator_index"), 1),
        [b'B', ..] => (named("operator_cast"), 1),
        [b'C', ..] => (named("operator_arrow"), 1),
        [b'D', ..] => (named("operator_star"), 1),
        [b'E', ..] => (named("operator_increment"), 1),
        [b'F', ..] => (named("operator_decrement"), 1),
        [b'G', ..] => (named("operator_minus"), 1),
        [b'H', ..] => (named("operator_plus"), 1),
        [b'I', ..] => (named("operator_and"), 1),
        [b'J', ..] => (named("operator_arrow_star"), 1),
        [b'K', ..] => (named("operator_divide"), 1),
        [b'L', ..] => (named("operator_modulo"), 1),
        [b'M', ..] => (named("operator_less"), 1),
        [b'N', ..] => (named("operator_less_equal"), 1),
        [b'O', ..] => (named("operator_greater"), 1),
        [b'P', ..] => (named("operator_greater_equal"), 1),
        [b'Q', ..] => (named("operator_comma"), 1),
        [b'R', ..] => (named("operator_call"), 1),
        [b'S', ..] => (named("operator_complement"), 1),
        [b'T', ..] => (named("operator_xor"), 1),
        [b'U', ..] => (named("operator_or"), 1),
        [b'V', ..] => (named("operator_logical_and"), 1),
        [b'W', ..] => (named("operator_logical_or"), 1),
        [b'X', ..] => (named("operator_multiply_assign"), 1),
        [b'Y', ..] => (named("operator_plus_assign"), 1),
        [b'Z', ..] => (named("operator_minus_assign"), 1),
        [b'_', second, ..] => (
            match second {
                b'0' => named("operator_divide_assign"),
                b'1' => named("operator_modulo_assign"),
                b'2' => named("operator_shift_right_assign"),
                b'3' => named("operator_shift_left_assign"),
                b'4' => named("operator_and_assign"),
                b'5' => named("operator_or_assign"),
                b'6' => named("operator_xor_assign"),
                b'7' => named("vftable"),
                b'8' => named("vbtable"),
                b'9' => named("vcall"),
                b'D' => named("vbase_destructor"),
                b'E' => named("vector_deleting_destructor"),
                b'F' => named("default_constructor_closure"),
                b'G' => named("scalar_deleting_destructor"),
                b'H' => named("vector_constructor_iterator"),
                b'I' => named("vector_destructor_iterator"),
                b'J' => named("vector_vbase_constructor_iterator"),
                b'L' => named("eh_vector_constructor_iterator"),
                b'M' => named("eh_vector_destructor_iterator"),
                b'N' => named("eh_vector_vbase_constructor_iterator"),
                b'O' => named("copy_constructor_closure"),
                b'U' => named("operator_new_array"),
                b'V' => named("operator_delete_array"),
                _ => None,
            },
            2,
        ),
        _ => (None, 0),
    };
    value.map(|(special, _)| (special, length))
}

/// An identifier fragment: the bytes before the next `@`, which must be
/// characters of a C++ identifier.
fn fragment(input: &[u8]) -> Option<(&str, usize)> {
    let end = input.iter().position(|&byte| byte == b'@')?;
    let text = &input[..end];
    if text.is_empty()
        || text[0].is_ascii_digit()
        || !text
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
    {
        return None;
    }
    Some((std::str::from_utf8(text).ok()?, end + 1))
}

/// Record a simple name in the back-reference table: the first ten
/// distinct names, in order. A name already in the table takes no new slot
/// (LLVM `MicrosoftDemangle`'s `memorizeString`).
fn memorize<'a>(seen: &mut Vec<&'a str>, text: &'a str) {
    if seen.len() < 10 && !seen.contains(&text) {
        seen.push(text);
    }
}

/// The qualified name of a Microsoft decorated symbol, outermost scope
/// first and joined by `::`. `None` for anything that is not a decorated
/// name this module reads.
pub fn qualified_name(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    if bytes.len() > MAX_INPUT_BYTES || bytes.first() != Some(&b'?') {
        return None;
    }
    let mut at = 1;
    // Fragments seen so far, which a digit refers back to.
    let mut seen: Vec<&str> = Vec::new();
    let mut first: Option<Special> = None;
    let mut parts: Vec<&str> = Vec::new();
    if bytes.get(at) == Some(&b'?') {
        // `??$` is a template name and `??_C`/`??_R` are data. Neither is
        // read.
        let (kind, length) = special(bytes.get(at + 1..)?)?;
        first = Some(kind);
        at += 1 + length;
    } else {
        let (text, length) = fragment(&bytes[at..])?;
        memorize(&mut seen, text);
        parts.push(text);
        at += length;
    }
    loop {
        if parts.len() + usize::from(first.is_some()) > MAX_PARTS {
            return None;
        }
        match bytes.get(at)? {
            b'@' => {
                at += 1;
                break;
            }
            digit @ b'0'..=b'9' => {
                let text = seen.get(usize::from(digit - b'0'))?;
                parts.push(text);
                at += 1;
            }
            b'?' => {
                // An anonymous namespace `?A0x<hex>@` is the one nested form
                // read; templates and nested decorated names are not.
                let rest = &bytes[at + 1..];
                if rest.first() != Some(&b'A') {
                    return None;
                }
                let tag = &rest[1..];
                let end = tag.iter().position(|&byte| byte == b'@')?;
                if !tag[..end].iter().all(u8::is_ascii_alphanumeric) {
                    return None;
                }
                parts.push("anonymous_namespace");
                // The namespace's key takes a back-reference slot, as
                // every simple name does.
                memorize(&mut seen, std::str::from_utf8(&tag[..end]).ok()?);
                at += 2 + end + 1;
            }
            _ => {
                let (text, length) = fragment(&bytes[at..])?;
                memorize(&mut seen, text);
                parts.push(text);
                at += length;
            }
        }
    }
    // A name with no type encoding after it is not a decorated function or
    // object name.
    if at >= bytes.len() {
        return None;
    }
    // `parts` holds the name (unless special) and then the scopes from the
    // innermost out.
    let (leaf, scopes): (String, &[&str]) = match first {
        None => (parts[0].to_owned(), &parts[1..]),
        Some(Special::Constructor) => ((*parts.first()?).to_owned(), &parts[..]),
        Some(Special::Destructor) => (format!("~{}", parts.first()?), &parts[..]),
        Some(Special::Named(text)) => (text.to_owned(), &parts[..]),
    };
    let mut out = String::new();
    for scope in scopes.iter().rev() {
        out.push_str(scope);
        out.push_str("::");
    }
    out.push_str(&leaf);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected values are the qualified names `undname` prints for these
    // decorations (the type part is the documented encoding: `YAXXZ` is a
    // `void __cdecl f(void)`, `UEAAKXZ` a public virtual `ULONG` member
    // without parameters).
    #[test]
    fn decodes_plain_member_and_namespace_names() {
        assert_eq!(qualified_name("?f@@YAXXZ").as_deref(), Some("f"));
        assert_eq!(
            qualified_name("?Release@CFoo@@UEAAKXZ").as_deref(),
            Some("CFoo::Release")
        );
        assert_eq!(
            qualified_name("?Get@Inner@Outer@ns@@QEAAHXZ").as_deref(),
            Some("ns::Outer::Inner::Get")
        );
    }

    #[test]
    fn decodes_constructors_destructors_and_operators() {
        assert_eq!(
            qualified_name("??0CFoo@@QEAA@XZ").as_deref(),
            Some("CFoo::CFoo")
        );
        assert_eq!(
            qualified_name("??1CFoo@@UEAA@XZ").as_deref(),
            Some("CFoo::~CFoo")
        );
        assert_eq!(
            qualified_name("??_GCFoo@@UEAAPEAXI@Z").as_deref(),
            Some("CFoo::scalar_deleting_destructor")
        );
        assert_eq!(
            qualified_name("??2@YAPEAX_K@Z").as_deref(),
            Some("operator_new")
        );
        assert_eq!(
            qualified_name("??4CFoo@@QEAAAEAV0@AEBV0@@Z").as_deref(),
            Some("CFoo::operator_assign")
        );
    }

    #[test]
    fn follows_back_references_and_anonymous_namespaces() {
        // `1` repeats the second fragment, `Outer`.
        assert_eq!(
            qualified_name("?a@Outer@1@@YAXXZ").as_deref(),
            Some("Outer::Outer::a")
        );
        assert_eq!(
            qualified_name("?Helper@?A0x1b2c3d4e@@YAXXZ").as_deref(),
            Some("anonymous_namespace::Helper")
        );
        // The anonymous namespace's key is back-reference 1, so `2` names
        // `Cls` (table: `f`, `0x1b2c3d4e`, `Cls`).
        assert_eq!(
            qualified_name("?f@?A0x1b2c3d4e@Cls@2@@YAXXZ").as_deref(),
            Some("Cls::Cls::anonymous_namespace::f")
        );
        // A repeated simple name takes no second slot: `Outer` is 1 and
        // `Inner` is 2.
        assert_eq!(
            qualified_name("?a@Outer@Outer@Inner@2@@YAXXZ").as_deref(),
            Some("Inner::Inner::Outer::Outer::a")
        );
    }

    #[test]
    fn leaves_what_it_does_not_read() {
        // Not decorated, templates, string literals, missing type encoding.
        assert_eq!(qualified_name("CreateFileW"), None);
        assert_eq!(qualified_name("??$Make@H@@YAXXZ"), None);
        assert_eq!(qualified_name("?Get@?$Box@H@@QEAAHXZ"), None);
        assert_eq!(qualified_name("??_C@_05ABCDEF@hello@"), None);
        assert_eq!(qualified_name("?f@@"), None);
        assert_eq!(qualified_name("?"), None);
        assert_eq!(qualified_name("?9bad@@YAXXZ"), None);
        // A back reference to a fragment that was never seen.
        assert_eq!(qualified_name("?a@5@@YAXXZ"), None);
    }

    #[test]
    fn hostile_input_is_bounded() {
        let deep = format!("?a@{}@YAXXZ", "b@".repeat(40));
        assert_eq!(qualified_name(&deep), None);
        let long = format!("?{}@@YAXXZ", "x".repeat(MAX_INPUT_BYTES));
        assert_eq!(qualified_name(&long), None);
        // Back references cannot grow the output beyond the part bound.
        let refs = format!("?a@b@{}@YAXXZ", "0".repeat(200));
        assert_eq!(qualified_name(&refs), None);
        assert!(qualified_name(&format!("?a@b@{}@YAXXZ", "0".repeat(20))).is_some());
    }
}

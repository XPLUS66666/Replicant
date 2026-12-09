//! Imported prototypes as saved types.
//!
//! An import keeps every prototype another tool states as text
//! ([`super::PROTOTYPE`]). This module also reads that text with zword's C
//! declaration parser and, when every type in it is known, writes a
//! `type.function_signature` entry with `source: "imported"`, so `decompile`
//! applies it at read time like a declared or debug-info signature, and says
//! where it came from.
//!
//! Nothing is guessed. A type name is known when the binary's saved types
//! or the built-in library define it, when it is one of Ghidra's own
//! fixed-size scalar names ([`ghidra_scalar`]), or when the import file
//! itself defines it (a Ghidra `TYPE_DEF`, or a structure or union, which
//! Ghidra prints without `struct`). Typedefs taken from the file are written
//! as `type.typedef` entries with the same source. A prototype with any other
//! type name, or one the parser does not accept, stays text and is counted.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
};

use serde_json::{Value, json};

use super::model::Format;
use crate::{
    annotations::AnnotationSet,
    types::{
        builtin::Platform,
        c::{self, Resolver},
        model::{Abi, DefKind, Signature, Ty, TypeDef},
        store::{self, Resolvers},
    },
};

/// Typedefs of one file kept for resolution.
pub const MAX_FILE_TYPEDEFS: usize = 65_536;
/// Typedefs resolved through each other.
const MAX_TYPEDEF_DEPTH: u32 = 16;

/// What an import file says about type names.
#[derive(Debug, Default)]
pub struct FileTypes {
    /// Typedef name to the target type as the file writes it. `None` when
    /// the file gives the name two different targets.
    pub typedefs: BTreeMap<String, Option<String>>,
    /// Structure and union names.
    pub aggregates: BTreeMap<String, DefKind>,
}

/// The image's ABI, as the types tools record it.
#[derive(Debug, Clone)]
pub struct Target {
    pub abi: Abi,
    pub platform: Platform,
    pub format: String,
    pub architecture: String,
}

/// Ghidra's built-in scalar names of fixed meaning, as the C type zword
/// lays out for them. `undefined` and `undefinedN` are Ghidra's placeholder
/// for N bytes of unknown type: the name is kept and the size is exact; the
/// unsigned integer is only how the bytes are stored here.
pub fn ghidra_scalar(name: &str) -> Option<&'static str> {
    Some(match name {
        "undefined" | "undefined1" | "byte" | "uchar" => "unsigned char",
        "undefined2" | "ushort" | "word" | "wchar16" => "unsigned short",
        "undefined4" | "uint" | "dword" | "wchar32" => "unsigned int",
        "undefined8" | "ulonglong" | "qword" => "unsigned long long",
        "sbyte" => "signed char",
        "sword" => "short",
        "sdword" => "int",
        "longlong" | "sqword" => "long long",
        "ulong" => "unsigned long",
        "float4" => "float",
        "float8" => "double",
        "pointer" => "void *",
        _ => return None,
    })
}

/// A Ghidra placeholder type name.
fn is_placeholder_name(name: &str) -> bool {
    name.strip_prefix("undefined")
        .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_digit()))
}

/// The binary's saved types and the built-ins first, then what the import
/// file itself defines.
struct ImportResolver<'a> {
    base: Resolvers<'a>,
    abi: Abi,
    ghidra: bool,
    file: &'a FileTypes,
    /// Definitions taken from the file for the prototype being read.
    touched: RefCell<BTreeMap<String, TypeDef>>,
    depth: Cell<u32>,
}

impl ImportResolver<'_> {
    fn from_file(&self, name: &str) -> Option<TypeDef> {
        let mut def = TypeDef::new(DefKind::Typedef, name);
        if self.ghidra
            && let Some(text) = ghidra_scalar(name)
        {
            def.target = Some(c::parse_type(text, &self.abi, &c::NoTypes).ok()?);
            return Some(def);
        }
        if let Some(target) = self.file.typedefs.get(name) {
            // Two targets for one name: not known which is meant.
            let text = target.as_deref()?;
            if text == name {
                // `typedef struct tag tag`, as Ghidra writes it.
                let kind = *self.file.aggregates.get(name)?;
                def.target = Some(Ty::Named {
                    kind,
                    name: name.to_owned(),
                });
                return Some(def);
            }
            if self.depth.get() >= MAX_TYPEDEF_DEPTH {
                return None;
            }
            self.depth.set(self.depth.get() + 1);
            let parsed = c::parse_type(text, &self.abi, self);
            self.depth.set(self.depth.get() - 1);
            def.target = Some(parsed.ok()?);
            return Some(def);
        }
        let kind = *self.file.aggregates.get(name)?;
        def.target = Some(Ty::Named {
            kind,
            name: name.to_owned(),
        });
        Some(def)
    }
}

impl Resolver for ImportResolver<'_> {
    fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef> {
        if let Some(found) = self.base.lookup(kind, name) {
            return Some(found);
        }
        if kind != DefKind::Typedef {
            return None;
        }
        if let Some(found) = self.touched.borrow().get(name) {
            return Some(found.clone());
        }
        let found = self.from_file(name)?;
        self.touched
            .borrow_mut()
            .insert(name.to_owned(), found.clone());
        Some(found)
    }

    fn layout_of(&self, kind: DefKind, name: &str) -> Option<(Option<u64>, Option<u32>, bool)> {
        self.base.layout_of(kind, name)
    }
}

/// Why a prototype stays text.
#[derive(Debug, Clone, PartialEq)]
pub struct Kept {
    /// `type_unknown`, `type_unparsed` or `type_placeholder`.
    pub reason: &'static str,
    pub message: String,
}

/// A prototype read as a signature.
#[derive(Debug, Clone)]
pub struct Promoted {
    /// The `type.function_signature` value.
    pub value: Value,
    /// `type.typedef` values of the file's definitions the signature uses.
    pub typedefs: Vec<(String, Value)>,
}

/// Reads the prototypes of one import against one annotation set.
pub struct Promoter<'a> {
    target: &'a Target,
    resolver: ImportResolver<'a>,
    from: &'static str,
    origin: Value,
}

/// A parameter name Ghidra made itself.
fn is_generated_parameter(name: &str) -> bool {
    name.strip_prefix("param_")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= crate::annotations::MAX_NAME_BYTES
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Ghidra writes `return [convention] name(parameters)`, and its names need
/// not be C identifiers (`Class::method`, `Catch_All@14002756e`). The name
/// and the text with a plain identifier in its place.
fn split_ghidra_name(text: &str) -> Option<(&str, String)> {
    let open = text.find('(')?;
    let head = text[..open].trim_end();
    let start = head
        .rfind(|c: char| c.is_whitespace() || c == '*')
        .map_or(0, |at| at + 1);
    let name = &head[start..];
    if name.is_empty() {
        return None;
    }
    Some((name, format!("{}zw_f{}", &head[..start], &text[open..])))
}

fn placeholder(ty: &Ty) -> bool {
    matches!(ty, Ty::Named { kind: DefKind::Typedef, name } if is_placeholder_name(name))
}

impl<'a> Promoter<'a> {
    pub fn new(
        set: &'a AnnotationSet,
        target: &'a Target,
        file: &'a FileTypes,
        format: Format,
        file_sha256: &str,
    ) -> Self {
        Self {
            target,
            resolver: ImportResolver {
                base: Resolvers::new(set, &target.abi, target.platform),
                abi: target.abi,
                ghidra: format == Format::GhidraXml,
                file,
                touched: RefCell::new(BTreeMap::new()),
                depth: Cell::new(0),
            },
            from: format.id(),
            origin: json!({"format": format.id(), "file_sha256": file_sha256}),
        }
    }

    /// The origin every entry of this import carries.
    pub fn origin(&self) -> &Value {
        &self.origin
    }

    fn parse(&self, text: &str) -> Result<(Option<String>, Signature), Kept> {
        let text = text.trim().trim_end_matches(';').trim_end();
        let (stated_name, parse_text) = if self.resolver.ghidra {
            match split_ghidra_name(text) {
                Some((name, rebuilt)) => (Some(name.to_owned()), rebuilt),
                None => {
                    return Err(Kept {
                        reason: "type_unparsed",
                        message: "the text has no function name before '('".to_owned(),
                    });
                }
            }
        } else {
            (None, text.to_owned())
        };
        match c::parse_prototype(&parse_text, &self.target.abi, &self.resolver) {
            Ok((name, signature)) => Ok((Some(stated_name.unwrap_or(name)), signature)),
            Err(diagnostic) => Err(Kept {
                reason: if diagnostic.message.starts_with("unknown type name") {
                    "type_unknown"
                } else {
                    "type_unparsed"
                },
                message: diagnostic.message,
            }),
        }
    }

    /// Read one prototype. `Err` says why it stays text only.
    pub fn promote(&self, text: &str) -> Result<Promoted, Kept> {
        self.resolver.touched.borrow_mut().clear();
        let (name, mut signature) = self.parse(text)?;
        let stated: Vec<&Ty> = signature
            .ret
            .iter()
            .chain(signature.params.iter().map(|(_, ty)| ty))
            .collect();
        if stated.iter().any(|ty| placeholder(ty)) && stated.iter().all(|ty| placeholder(ty)) {
            return Err(Kept {
                reason: "type_placeholder",
                message: "every type is the other tool's placeholder for an unknown type"
                    .to_owned(),
            });
        }
        if self.resolver.ghidra {
            for (param, _) in &mut signature.params {
                if is_generated_parameter(param) {
                    param.clear();
                }
            }
        }
        let name = name.filter(|name| is_identifier(name) && !super::is_generated(name));
        let mut value = store::signature_to_json(name.as_deref(), &signature, store::IMPORTED);
        value["abi"] = json!(self.target.abi.name);
        value["from"] = json!(self.from);
        value["origin"] = self.origin.clone();
        value["stated"] = json!(text);
        let typedefs = self
            .resolver
            .touched
            .borrow()
            .iter()
            .map(|(name, def)| {
                let mut value = store::def_to_json(
                    def,
                    store::IMPORTED,
                    &self.target.abi,
                    &self.resolver,
                    None,
                );
                value["from"] = json!(self.from);
                value["origin"] = self.origin.clone();
                if is_placeholder_name(name) {
                    value["placeholder"] = json!(true);
                }
                (name.clone(), value)
            })
            .collect();
        Ok(Promoted { value, typedefs })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(abi: Abi, platform: Platform) -> Target {
        Target {
            abi,
            platform,
            format: "ELF".to_owned(),
            architecture: "x86-64".to_owned(),
        }
    }

    fn file() -> FileTypes {
        let mut file = FileTypes::default();
        for (name, to) in [
            ("__mode_t", "uint"),
            ("stream_t", "_IO_FILE"),
            ("_IO_FILE", "_IO_FILE"),
            ("loop_a", "loop_b"),
            ("loop_b", "loop_a"),
        ] {
            file.typedefs.insert(name.to_owned(), Some(to.to_owned()));
        }
        file.typedefs.insert("twice".to_owned(), None);
        file.aggregates
            .insert("_IO_FILE".to_owned(), DefKind::Struct);
        file.aggregates.insert("conn".to_owned(), DefKind::Struct);
        file
    }

    #[test]
    fn ghidra_spellings_and_file_types_are_read_and_unknown_names_are_not_guessed() {
        let set = AnnotationSet::default();
        let target = target(Abi::SYSV_X86_64, Platform::Posix);
        let file = file();
        let promoter = Promoter::new(&set, &target, &file, Format::GhidraXml, &"ab".repeat(32));
        let done = promoter
            .promote("int __fastcall zw_fn_0(int count, char * text)")
            .unwrap();
        assert_eq!(done.value["source"], "imported");
        assert_eq!(done.value["from"], "ghidra_xml");
        assert_eq!(done.value["origin"]["format"], "ghidra_xml");
        assert_eq!(done.value["origin"]["file_sha256"], "ab".repeat(32));
        assert_eq!(done.value["name"], "zw_fn_0");
        assert_eq!(done.value["calling_convention"], "fastcall");
        assert_eq!(
            done.value["stated"],
            "int __fastcall zw_fn_0(int count, char * text)"
        );
        assert!(done.typedefs.is_empty());
        let signature = store::signature_from_json(&done.value).unwrap();
        assert_eq!(signature.params.len(), 2);
        assert_eq!(signature.params[0].0, "count");

        // Ghidra scalars, a file typedef and a struct printed bare become
        // typedefs of the same source; generated parameter names are dropped.
        let done = promoter
            .promote(
                "ulonglong open_all(conn * c, __mode_t __mode, undefined8 param_3, stream_t * out)",
            )
            .unwrap();
        let names: Vec<&str> = done
            .typedefs
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "_IO_FILE",
                "__mode_t",
                "conn",
                "stream_t",
                "uint",
                "ulonglong",
                "undefined8"
            ]
        );
        for (name, value) in &done.typedefs {
            assert_eq!(value["source"], "imported", "{name}");
            assert_eq!(value["origin"]["format"], "ghidra_xml", "{name}");
            assert_eq!(
                value["placeholder"] == true,
                name == "undefined8",
                "{name}: {value}"
            );
        }
        let signature = store::signature_from_json(&done.value).unwrap();
        assert_eq!(signature.params[2].0, "", "param_3 is Ghidra's own name");
        assert_eq!(signature.params[1].0, "__mode");
        assert_eq!(
            signature.params[0].1,
            Ty::Pointer {
                to: Box::new(Ty::Named {
                    kind: DefKind::Typedef,
                    name: "conn".to_owned()
                }),
                size: 8,
                reference: false,
            }
        );

        // A name that is not a C identifier still parses; it is not stored.
        let done = promoter
            .promote("undefined * __fastcall Catch_All@14002756e(int a)")
            .unwrap();
        assert_eq!(done.value["name"], Value::Null);

        for (text, reason) in [
            ("int f(HWND__ * window)", "type_unknown"),
            ("int f(twice value)", "type_unknown"),
            ("int f(loop_a value)", "type_unknown"),
            ("int f(vector<int> * items)", "type_unknown"),
            ("int f(int a,, int b)", "type_unparsed"),
            ("no parenthesis", "type_unparsed"),
            (
                "undefined __fastcall DelayLoad_X(undefined8 param_1, undefined8 param_2)",
                "type_placeholder",
            ),
            ("undefined _guard_dispatch_icall(void)", "type_placeholder"),
        ] {
            let kept = promoter.promote(text).unwrap_err();
            assert_eq!(kept.reason, reason, "{text}: {}", kept.message);
        }
        // Types the function has beside placeholders are kept, and a
        // prototype without placeholders is a statement.
        assert!(promoter.promote("int f(undefined8 param_1)").is_ok());
        assert!(promoter.promote("void f(void)").is_ok());
        assert!(promoter.promote("void f(undefined8 param_1)").is_err());
    }

    #[test]
    fn other_formats_get_no_ghidra_spellings_and_saved_types_win() {
        let set = AnnotationSet::default();
        let target = target(Abi::WIN64, Platform::Windows);
        let file = FileTypes::default();
        let promoter = Promoter::new(&set, &target, &file, Format::Idc, &"cd".repeat(32));
        let done = promoter
            .promote("int __cdecl start_parser(HANDLE file, DWORD flags);")
            .unwrap();
        assert_eq!(done.value["name"], "start_parser");
        assert_eq!(done.value["from"], "idc");
        assert!(done.typedefs.is_empty(), "HANDLE and DWORD are built in");
        let kept = promoter.promote("uint f(uint a)").unwrap_err();
        assert_eq!(kept.reason, "type_unknown");
    }
}

use crate::jvm::{
    JvmBootstrapArgument, JvmConstantValue, JvmDynamicSite, JvmHandle, JvmName, JvmValueKind,
};
use JvmBootstrapArgument::{Constant, Dynamic, Handle, MethodType};

const MAX_ARG_LIST_BYTES: usize = 700;
const MAX_QUOTED_BYTES: usize = 256;
const CALL_SITE_PREFIX: &str =
    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;";
const CALL_SITE_RETURN: &str = ")Ljava/lang/invoke/CallSite;";
const NULL_CONSTANT_DESCRIPTOR: &str = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;";

pub(crate) fn symbolic_operands(
    index: u16,
    site: &JvmDynamicSite,
) -> (Vec<String>, Option<String>) {
    let mut shortened = false;
    let bootstrap = format!(
        "bootstrap({}, {:#x}, {})",
        site.bootstrap_index,
        site.bootstrap_file_offset,
        handle(&site.bootstrap, &mut shortened)
    );
    let mut operands = vec![
        format!("#{index}"),
        quoted(&site.name, &mut shortened),
        quoted(&site.descriptor, &mut shortened),
        bootstrap,
        format!(
            "static_args({})",
            argument_list(&site.arguments, &mut shortened)
        ),
    ];
    let diagnostic = match semantics(site, &mut shortened) {
        Ok(semantics) => {
            operands.push(semantics);
            if shortened {
                Some("dynamic linkage metadata preview is incomplete")
            } else if site
                .arguments
                .iter()
                .any(|arg| matches!(arg, Dynamic { .. }))
            {
                Some("nested dynamic bootstrap argument remains symbolic")
            } else {
                None
            }
        }
        Err(reason) => {
            operands.push("unresolved_bootstrap".into());
            Some(reason)
        }
    };
    (operands, diagnostic.map(str::to_owned))
}

fn semantics(site: &JvmDynamicSite, shortened: &mut bool) -> Result<String, &'static str> {
    let bootstrap = &site.bootstrap;
    if bootstrap.reference_kind != 6
        || [&bootstrap.owner, &bootstrap.name, &bootstrap.descriptor]
            .into_iter()
            .any(|name| name.truncated || name.lossy)
    {
        return Err("unrecognized dynamic bootstrap handle");
    }
    let descriptor = bootstrap.descriptor.value.as_str();
    let args = descriptor
        .strip_prefix(CALL_SITE_PREFIX)
        .and_then(|value| value.strip_suffix(CALL_SITE_RETURN));
    match (
        site.is_constant,
        bootstrap.owner.value.as_str(),
        bootstrap.name.value.as_str(),
        args,
    ) {
        (
            false,
            "java/lang/invoke/LambdaMetafactory",
            "metafactory",
            Some(
                "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;",
            ),
        ) => lambda(site, false, shortened),
        (
            false,
            "java/lang/invoke/LambdaMetafactory",
            "altMetafactory",
            Some("[Ljava/lang/Object;"),
        ) => lambda(site, true, shortened),
        (false, "java/lang/invoke/StringConcatFactory", "makeConcat", Some("")) => {
            concat(site, false, shortened)
        }
        (
            false,
            "java/lang/invoke/StringConcatFactory",
            "makeConcatWithConstants",
            Some("Ljava/lang/String;[Ljava/lang/Object;"),
        ) => concat(site, true, shortened),
        (true, "java/lang/invoke/ConstantBootstraps", "nullConstant", _)
            if descriptor == NULL_CONSTANT_DESCRIPTOR =>
        {
            if site.arguments.is_empty() && site.signature.result == Some(JvmValueKind::Reference) {
                Ok("null_constant".into())
            } else {
                Err("unsupported arguments or result type for ConstantBootstraps.nullConstant")
            }
        }
        _ => Err("unrecognized dynamic bootstrap target or signature"),
    }
}

fn lambda(
    site: &JvmDynamicSite,
    alternate: bool,
    shortened: &mut bool,
) -> Result<String, &'static str> {
    const SHAPE: &str = "unsupported LambdaMetafactory linkage shape";
    let [
        sam @ MethodType {
            signature: sam_type,
            ..
        },
        Handle(implementation),
        instantiated @ MethodType {
            signature: instantiated_type,
            ..
        },
        rest @ ..,
    ] = site.arguments.as_slice()
    else {
        return Err(SHAPE);
    };
    let target = implementation.signature.as_ref().ok_or(SHAPE)?;
    let receiver = match implementation.reference_kind {
        5 | 7 | 9 => 1,
        6 | 8 => 0,
        _ => return Err(SHAPE),
    };
    let captures = site.signature.parameters.len();
    let sam_arity = sam_type.parameters.len();
    let factory_result = descriptor_result(&site.descriptor.value);
    if !factory_result.is_some_and(|result| result.starts_with('L'))
        || sam_type.parameters != instantiated_type.parameters
        || sam_type.result != instantiated_type.result
        || captures + sam_arity != target.parameters.len() + receiver
        || (instantiated_type.result.is_some()
            && target.result.is_none()
            && implementation.reference_kind != 8)
    {
        return Err(SHAPE);
    }
    // Instance handles have a leading receiver absent from the member's descriptor.
    let implementation_parameters = std::iter::repeat_n(JvmValueKind::Reference, receiver)
        .chain(target.parameters.iter().copied());
    if !site
        .signature
        .parameters
        .iter()
        .copied()
        .zip(implementation_parameters)
        .all(|(capture, expected)| capture == expected)
    {
        return Err(SHAPE);
    }

    let mut flags = 0;
    let mut markers = &[][..];
    let mut bridges = &[][..];
    if alternate {
        let (value, mut tail) = take_integer(rest).ok_or(SHAPE)?;
        flags = value;
        if flags & !7 != 0 {
            return Err("unsupported LambdaMetafactory flags");
        }
        if flags & 2 != 0 {
            (markers, tail) = take_counted(tail).ok_or(SHAPE)?;
            if !markers.iter().all(|arg| {
                matches!(arg, Constant { value: JvmConstantValue::Class(name), .. } if !name.value.starts_with('['))
            }) {
                return Err(SHAPE);
            }
        }
        if flags & 4 != 0 {
            (bridges, tail) = take_counted(tail).ok_or(SHAPE)?;
            if !bridges.iter().all(|arg| {
                matches!(arg, MethodType { signature, .. } if signature.parameters.len() == sam_arity)
            }) {
                return Err(SHAPE);
            }
        }
        if !tail.is_empty() {
            return Err(SHAPE);
        }
    } else if !rest.is_empty() {
        return Err(SHAPE);
    }
    Ok(format!(
        "lambda(captures={captures}, sam={}, implementation={}, instantiated={}, flags={flags:#x}, markers={}, bridges={})",
        argument(sam, shortened),
        handle(implementation, shortened),
        argument(instantiated, shortened),
        index_list(markers),
        index_list(bridges)
    ))
}

fn take_integer(args: &[JvmBootstrapArgument]) -> Option<(i32, &[JvmBootstrapArgument])> {
    match args.split_first()? {
        (
            Constant {
                value: JvmConstantValue::Integer(value),
                ..
            },
            rest,
        ) => Some((*value, rest)),
        _ => None,
    }
}

fn take_counted(
    args: &[JvmBootstrapArgument],
) -> Option<(&[JvmBootstrapArgument], &[JvmBootstrapArgument])> {
    let (count, rest) = take_integer(args)?;
    rest.split_at_checked(usize::try_from(count).ok()?)
}

fn concat(
    site: &JvmDynamicSite,
    has_recipe: bool,
    shortened: &mut bool,
) -> Result<String, &'static str> {
    const SHAPE: &str = "unsupported StringConcatFactory linkage shape";
    let slots: usize = site
        .signature
        .parameters
        .iter()
        .map(|kind| kind.slots())
        .sum();
    let result = descriptor_result(&site.descriptor.value);
    if slots > 200
        || !matches!(
            result,
            Some(
                "Ljava/lang/String;"
                    | "Ljava/lang/Object;"
                    | "Ljava/lang/CharSequence;"
                    | "Ljava/lang/Comparable;"
                    | "Ljava/io/Serializable;"
                    | "Ljava/lang/constant/Constable;"
                    | "Ljava/lang/constant/ConstantDesc;"
            )
        )
    {
        return Err(SHAPE);
    }
    let parameters = site.signature.parameters.len();
    if !has_recipe {
        return if site.arguments.is_empty() {
            Ok(format!("string_concat(arguments={parameters})"))
        } else {
            Err(SHAPE)
        };
    }
    let [
        Constant {
            index,
            value: JvmConstantValue::String(recipe),
        },
        constants @ ..,
    ] = site.arguments.as_slice()
    else {
        return Err(SHAPE);
    };
    if recipe.truncated || recipe.lossy {
        return Err("StringConcatFactory recipe is incomplete");
    }
    let (mut arguments, mut static_constants) = (0, 0);
    for ch in recipe.value.chars() {
        match ch {
            '\u{1}' => arguments += 1,
            '\u{2}' => static_constants += 1,
            _ => {}
        }
    }
    if arguments != parameters || static_constants != constants.len() {
        return Err("StringConcatFactory recipe placeholders disagree with the arguments");
    }
    Ok(format!(
        "string_concat(recipe=#{index} {}, arguments={arguments}, constants={static_constants})",
        quoted(recipe, shortened)
    ))
}

fn descriptor_result(descriptor: &str) -> Option<&str> {
    let mut inside_class = false;
    for (offset, byte) in descriptor.bytes().enumerate() {
        match byte {
            b'L' => inside_class = true,
            b';' => inside_class = false,
            b')' if !inside_class => return Some(&descriptor[offset + 1..]),
            _ => {}
        }
    }
    None
}

fn handle(handle: &JvmHandle, shortened: &mut bool) -> String {
    format!(
        "handle(#{}, {}, #{}, {}, {}, {})",
        handle.index,
        handle.reference_kind,
        handle.target_index,
        quoted(&handle.owner, shortened),
        quoted(&handle.name, shortened),
        quoted(&handle.descriptor, shortened)
    )
}

fn argument_list(args: &[JvmBootstrapArgument], shortened: &mut bool) -> String {
    let mut preview = Vec::new();
    let mut bytes = 2;
    for arg in args {
        let formatted = argument(arg, shortened);
        bytes += formatted.len() + 2;
        if bytes > MAX_ARG_LIST_BYTES {
            *shortened = true;
            return index_list(args);
        }
        preview.push(formatted);
    }
    format!("[{}]", preview.join(", "))
}

fn index_list(args: &[JvmBootstrapArgument]) -> String {
    let indices: Vec<_> = args
        .iter()
        .map(|arg| match arg {
            Constant { index, .. } | MethodType { index, .. } | Dynamic { index } => *index,
            Handle(handle) => handle.index,
        })
        .map(|index| format!("#{index}"))
        .collect();
    format!("[{}]", indices.join(", "))
}

fn argument(arg: &JvmBootstrapArgument, shortened: &mut bool) -> String {
    match arg {
        Constant { index, value } => {
            let value = match value {
                JvmConstantValue::Integer(value) => value.to_string(),
                JvmConstantValue::FloatBits(value) => format!("float_bits(0x{value:08x})"),
                JvmConstantValue::Long(value) => format!("{value}L"),
                JvmConstantValue::DoubleBits(value) => format!("double_bits(0x{value:016x})"),
                JvmConstantValue::String(name) => format!("string({})", quoted(name, shortened)),
                JvmConstantValue::Class(name) => format!("class({})", quoted(name, shortened)),
            };
            format!("#{index} {value}")
        }
        MethodType {
            index, descriptor, ..
        } => {
            format!("#{index} method_type({})", quoted(descriptor, shortened))
        }
        Handle(target) => handle(target, shortened),
        Dynamic { index } => format!("#{index} dynamic_constant"),
    }
}

fn quoted(name: &JvmName, shortened: &mut bool) -> String {
    let mut value = String::from("\"");
    for ch in name.value.chars() {
        let escaped: String = match ch {
            '\'' => String::from("'"),
            _ => ch.escape_debug().collect(),
        };
        if value.len() + escaped.len() >= MAX_QUOTED_BYTES {
            *shortened = true;
            value.push_str("\"…");
            return value;
        }
        value.push_str(&escaped);
    }
    value.push('"');
    if name.truncated || name.lossy {
        *shortened = true;
        value.push('…');
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jvm::JvmSignature;
    use JvmValueKind::{Long, Reference};

    fn name(value: &str) -> JvmName {
        JvmName {
            constant_pool_index: 0,
            file_offset: 0,
            byte_length: value.len(),
            value: value.into(),
            truncated: false,
            lossy: false,
        }
    }

    fn concat_site(recipe: &str) -> JvmDynamicSite {
        JvmDynamicSite {
            is_constant: false,
            name: name("makeConcatWithConstants"),
            descriptor: name("(J)Ljava/lang/String;"),
            signature: JvmSignature {
                parameters: vec![Long],
                result: Some(Reference),
            },
            bootstrap_index: 2,
            bootstrap_file_offset: 0x80,
            bootstrap: JvmHandle {
                index: 3,
                reference_kind: 6,
                target_index: 4,
                owner: name("java/lang/invoke/StringConcatFactory"),
                name: name("makeConcatWithConstants"),
                descriptor: name(&format!(
                    "{CALL_SITE_PREFIX}Ljava/lang/String;[Ljava/lang/Object;{CALL_SITE_RETURN}"
                )),
                signature: None,
            },
            arguments: vec![
                Constant {
                    index: 5,
                    value: JvmConstantValue::String(name(recipe)),
                },
                Constant {
                    index: 6,
                    value: JvmConstantValue::String(name("\u{1}\u{2}")),
                },
            ],
        }
    }

    #[test]
    fn concat_recipe_distinguishes_placeholders_and_escaped_literal_constants() {
        let site = concat_site("a=\u{1}:\u{2}!");
        let (operands, diagnostic) = symbolic_operands(7, &site);
        assert_eq!(diagnostic, None);
        assert_eq!(operands[0], "#7");
        assert!(operands[3].starts_with("bootstrap(2, 0x80, handle(#3, 6, #4,"));
        assert_eq!(
            operands[4],
            "static_args([#5 string(\"a=\\u{1}:\\u{2}!\"), #6 string(\"\\u{1}\\u{2}\")])"
        );
        assert_eq!(
            operands[5],
            "string_concat(recipe=#5 \"a=\\u{1}:\\u{2}!\", arguments=1, constants=1)"
        );
    }

    #[test]
    fn concat_shape_and_bootstrap_identity_must_match() {
        let mut site = concat_site("\u{1}\u{1}");
        let (operands, diagnostic) = symbolic_operands(7, &site);
        assert_eq!(operands[5], "unresolved_bootstrap");
        assert!(diagnostic.unwrap().contains("placeholders"));

        site.bootstrap.descriptor.value.push('X');
        let (operands, diagnostic) = symbolic_operands(7, &site);
        assert_eq!(operands[5], "unresolved_bootstrap");
        assert!(
            diagnostic
                .unwrap()
                .contains("bootstrap target or signature")
        );
    }

    #[test]
    fn static_argument_preview_keeps_ordered_indices_when_details_overflow() {
        let mut site = concat_site("\u{1}\u{2}");
        site.arguments = (11..20)
            .map(|index| Constant {
                index,
                value: JvmConstantValue::String(name(&"a".repeat(256))),
            })
            .collect();
        let (operands, diagnostic) = symbolic_operands(7, &site);
        assert_eq!(
            operands[4],
            "static_args([#11, #12, #13, #14, #15, #16, #17, #18, #19])"
        );
        assert!(diagnostic.is_some());
    }

    #[test]
    fn alternate_lambda_keeps_markers_and_bridge_types_in_order() {
        let mut site = concat_site("");
        site.name = name("apply");
        site.descriptor = name("()LTargetInterface;");
        site.signature.parameters.clear();
        site.bootstrap.owner = name("java/lang/invoke/LambdaMetafactory");
        site.bootstrap.name = name("altMetafactory");
        site.bootstrap.descriptor = name(&format!(
            "{CALL_SITE_PREFIX}[Ljava/lang/Object;{CALL_SITE_RETURN}"
        ));
        let method_type = |index, descriptor: &str| MethodType {
            index,
            descriptor: name(descriptor),
            signature: JvmSignature {
                parameters: vec![Reference],
                result: Some(Reference),
            },
        };
        let integer = |index, value| Constant {
            index,
            value: JvmConstantValue::Integer(value),
        };
        site.arguments = vec![
            method_type(5, "(Ljava/lang/Object;)Ljava/lang/Object;"),
            Handle(JvmHandle {
                index: 6,
                reference_kind: 5,
                target_index: 7,
                owner: name("java/lang/Object"),
                name: name("toString"),
                descriptor: name("()Ljava/lang/String;"),
                signature: Some(JvmSignature {
                    parameters: vec![],
                    result: Some(Reference),
                }),
            }),
            method_type(8, "(Ljava/lang/Object;)Ljava/lang/String;"),
            integer(9, 7),
            integer(10, 1),
            Constant {
                index: 11,
                value: JvmConstantValue::Class(name("Marker")),
            },
            integer(12, 1),
            method_type(13, "(Ljava/lang/Object;)Ljava/lang/String;"),
        ];
        let (operands, diagnostic) = symbolic_operands(20, &site);
        assert_eq!(diagnostic, None);
        assert!(operands[5].starts_with("lambda(captures=0, sam=#5 method_type("));
        assert!(operands[5].contains("implementation=handle(#6, 5, #7,"));
        assert!(operands[5].ends_with("flags=0x7, markers=[#11], bridges=[#13])"));

        site.arguments[3] = integer(9, 8);
        let (operands, diagnostic) = symbolic_operands(20, &site);
        assert_eq!(operands[5], "unresolved_bootstrap");
        assert!(diagnostic.unwrap().contains("flags"));
    }
}

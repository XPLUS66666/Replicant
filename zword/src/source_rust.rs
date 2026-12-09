use ra_ap_parser::{LexedStr, StrStep, TopEntryPoint};
use ra_ap_syntax::{
    AstNode, Edition, SyntaxKind, SyntaxNode, SyntaxToken, SyntaxTreeBuilder, WalkEvent, ast,
};
use serde::{Deserialize, Serialize};

const MAX_INPUT_BYTES: usize = 1024 * 1024;
const MAX_TOKENS: usize = 250_000;
const MAX_GROUP_DEPTH: usize = 64;
const MAX_EXPRESSION_TOKENS: usize = 512;
const MAX_TREE_DEPTH: usize = 1024;
const MAX_NAME_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Definition,
    Reference,
}

impl std::str::FromStr for Role {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "definition" => Ok(Self::Definition),
            "reference" => Ok(Self::Reference),
            _ => Err("role must be definition or reference"),
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RustSite {
    pub role: Role,
    pub kind: String,
    pub name: String,
    pub byte_start: usize,
    pub byte_end: usize,
    pub line: usize,
    pub container: Option<String>,
}

#[derive(Default)]
pub(crate) struct ParsedRust {
    pub sites: Vec<RustSite>,
    pub parsed: bool,
    pub parse_failed: bool,
    pub limited: bool,
}

/// Call on the index-build worker, which reserves extra stack for the Rust parser.
pub(crate) fn analyze(text: &str, edition: Edition, max_sites: usize) -> ParsedRust {
    std::panic::catch_unwind(|| {
        if text.len() > MAX_INPUT_BYTES {
            return ParsedRust {
                limited: true,
                ..ParsedRust::default()
            };
        }
        let lexed = LexedStr::new(edition, text);
        if let Some((root, parse_failed)) = parse(&lexed, edition) {
            extract(text, root, parse_failed, max_sites)
        } else {
            ParsedRust {
                limited: true,
                ..ParsedRust::default()
            }
        }
    })
    .unwrap_or_else(|_| ParsedRust {
        parse_failed: true,
        ..ParsedRust::default()
    })
}

/// Bound true delimiter nesting and long runs of Rust tokens. The lexer keeps
/// braces in strings and comments out of the nesting count. Angle brackets and
/// pipes are ambiguous, so count them conservatively across comma separators.
fn within_parse_budget(lexed: &LexedStr<'_>) -> bool {
    use SyntaxKind::*;

    if lexed.len() > MAX_TOKENS {
        return false;
    }

    #[derive(Default)]
    struct Group {
        closer: Option<SyntaxKind>,
        run: usize,
        angles: usize,
        pipes: usize,
    }

    let mut groups = vec![Group::default()];
    let mut total_run = 0;
    let mut total_angles = 0;
    let mut total_pipes = 0;
    let mut after_block = false;
    for kind in (0..lexed.len()).map(|index| lexed.kind(index)) {
        if kind.is_trivia() {
            continue;
        }
        let group = groups.last_mut().unwrap();
        if after_block
            && matches!(
                kind,
                FN_KW
                    | IMPL_KW
                    | STRUCT_KW
                    | ENUM_KW
                    | TRAIT_KW
                    | UNION_KW
                    | TYPE_KW
                    | MOD_KW
                    | USE_KW
                    | PUB_KW
                    | CONST_KW
                    | STATIC_KW
                    | LET_KW
                    | POUND
            )
        {
            // A new declaration or let statement after a closed brace starts
            // a fresh run. Continue counting chained blocks and else-if arms.
            total_run -= group.run;
            group.run = 0;
        }
        after_block = kind == R_CURLY;

        match kind {
            L_PAREN | L_BRACK | L_CURLY => {
                group.run += 1;
                total_run += 1;
                if groups.len() == MAX_GROUP_DEPTH {
                    return false;
                }
                let closer = match kind {
                    L_PAREN => R_PAREN,
                    L_BRACK => R_BRACK,
                    _ => R_CURLY,
                };
                groups.push(Group {
                    closer: Some(closer),
                    ..Group::default()
                });
            }
            R_PAREN | R_BRACK | R_CURLY if group.closer == Some(kind) => {
                total_run -= group.run;
                total_angles -= group.angles;
                total_pipes -= group.pipes;
                groups.pop();
            }
            SEMICOLON => {
                total_run -= group.run;
                total_angles -= group.angles;
                total_pipes -= group.pipes;
                group.run = 0;
                group.angles = 0;
                group.pipes = 0;
            }
            COMMA => {
                total_run -= group.run;
                group.run = 0;
            }
            _ => {
                group.run += 1;
                total_run += 1;
                match kind {
                    L_ANGLE => {
                        group.angles += 1;
                        total_angles += 1;
                    }
                    R_ANGLE if group.angles > 0 => {
                        group.angles -= 1;
                        total_angles -= 1;
                    }
                    PIPE => {
                        group.pipes += 1;
                        total_pipes += 1;
                    }
                    _ => {}
                }
            }
        }
        if total_run > MAX_EXPRESSION_TOKENS
            || total_angles > MAX_GROUP_DEPTH
            || total_pipes > MAX_EXPRESSION_TOKENS
        {
            return false;
        }
    }
    true
}

fn parse(lexed: &LexedStr<'_>, edition: Edition) -> Option<(SyntaxNode, bool)> {
    if !within_parse_budget(lexed) {
        return None;
    }
    let output = TopEntryPoint::SourceFile.parse(&lexed.to_input(edition));
    let mut builder = SyntaxTreeBuilder::default();
    let mut depth = 0;
    let mut limited = false;
    let mut parse_failed = lexed.errors().next().is_some();
    let complete_input = lexed.intersperse_trivia(&output, &mut |step| {
        if limited {
            return;
        }
        match step {
            StrStep::Enter { kind } => {
                depth += 1;
                if depth > MAX_TREE_DEPTH {
                    limited = true;
                } else {
                    builder.start_node(kind);
                }
            }
            StrStep::Exit => {
                depth -= 1;
                builder.finish_node();
            }
            StrStep::Token { kind, text } => builder.token(kind, text),
            StrStep::Error { .. } => parse_failed = true,
        }
    });
    if limited {
        return None;
    }
    let parsed = builder.finish();
    let parse_failed = parse_failed || !complete_input || !parsed.errors().is_empty();
    Some((parsed.syntax_node(), parse_failed))
}

fn extract(text: &str, root: SyntaxNode, parse_failed: bool, max_sites: usize) -> ParsedRust {
    use SyntaxKind::*;
    let mut result = ParsedRust {
        parsed: true,
        parse_failed,
        ..ParsedRust::default()
    };
    let line_starts: Vec<_> = text
        .match_indices('\n')
        .map(|(offset, _)| offset + 1)
        .collect();
    let mut containers: Vec<(SyntaxNode, Option<String>)> = Vec::new();
    let mut walk = root.preorder();
    while let Some(event) = walk.next() {
        let node = match event {
            WalkEvent::Enter(node) => node,
            WalkEvent::Leave(node) => {
                if containers.last().is_some_and(|(item, _)| item == &node) {
                    containers.pop();
                }
                continue;
            }
        };
        if node.kind() == TOKEN_TREE {
            walk.skip_subtree();
            continue;
        }
        if definition_kind(&node).is_some()
            && let Some(name) = node.children().find(|child| child.kind() == NAME)
            && let Some(token) = name_token(&name)
        {
            let normalized = normalize(token.text());
            containers.push((
                node,
                (normalized.len() <= MAX_NAME_BYTES).then(|| normalized.to_owned()),
            ));
            continue;
        }

        let (role, kind, container) = match node.kind() {
            NAME => {
                let Some(kind) = node.parent().as_ref().and_then(definition_kind) else {
                    continue;
                };
                let enclosing = containers.iter().rev().nth(1);
                (Role::Definition, kind, enclosing)
            }
            NAME_REF => {
                let Some(kind) = reference_kind(&node) else {
                    continue;
                };
                (Role::Reference, kind, containers.last())
            }
            _ => continue,
        };
        let Some(token) = name_token(&node) else {
            continue;
        };
        let normalized = normalize(token.text());
        if normalized.len() > MAX_NAME_BYTES {
            result.limited = true;
            continue;
        }
        if result.sites.len() == max_sites {
            result.limited = true;
            break;
        }

        let byte_start = usize::from(token.text_range().start());
        result.sites.push(RustSite {
            role,
            kind: kind.to_owned(),
            name: normalized.to_owned(),
            byte_start,
            byte_end: usize::from(token.text_range().end()),
            line: line_starts.partition_point(|start| *start <= byte_start) + 1,
            container: container.and_then(|(_, name)| name.clone()),
        });
    }
    result
}

fn name_token(node: &SyntaxNode) -> Option<SyntaxToken> {
    use SyntaxKind::*;
    node.first_token().filter(|token| {
        matches!(
            token.kind(),
            IDENT | SELF_KW | SELF_TYPE_KW | SUPER_KW | CRATE_KW | INT_NUMBER
        )
    })
}

fn normalize(name: &str) -> &str {
    name.strip_prefix("r#").unwrap_or(name)
}

fn definition_kind(node: &SyntaxNode) -> Option<&'static str> {
    use SyntaxKind::*;
    Some(match node.kind() {
        FN => {
            let has_self = ast::Fn::cast(node.clone())?
                .param_list()
                .is_some_and(|params| params.self_param().is_some());
            if has_self { "method" } else { "function" }
        }
        MODULE => "module",
        STRUCT => "struct",
        UNION => "union",
        ENUM => "enum",
        TRAIT => "trait",
        TYPE_ALIAS => "type_alias",
        CONST => "const",
        STATIC => "static",
        MACRO_RULES | MACRO_DEF => "macro",
        VARIANT => "variant",
        RECORD_FIELD => "field",
        RENAME => "import_alias",
        _ => return None,
    })
}

fn reference_kind(node: &SyntaxNode) -> Option<&'static str> {
    use SyntaxKind::*;

    let parent = node.parent()?;
    Some(match parent.kind() {
        METHOD_CALL_EXPR => "method_call",
        FIELD_EXPR | RECORD_EXPR_FIELD | RECORD_PAT_FIELD => "field",
        EXTERN_CRATE => "use_path",
        PATH_SEGMENT => {
            let mut path = parent.parent()?;
            let mut context = path.parent()?;
            let terminal = context.kind() != PATH;
            while context.kind() == PATH {
                path = context;
                context = path.parent()?;
            }
            match context.kind() {
                MACRO_CALL if terminal => "macro_call",
                MACRO_CALL => "macro_path",
                USE_TREE => "use_path",
                PATH_TYPE | TYPE_BOUND => "type_path",
                PATH_PAT | RECORD_PAT | TUPLE_STRUCT_PAT => "pattern_path",
                PATH_EXPR if terminal && is_callee(context) => "path_call",
                PATH_EXPR | RECORD_EXPR => "expression_path",
                _ => "path",
            }
        }
        _ => return None,
    })
}

fn is_callee(mut expr: SyntaxNode) -> bool {
    while let Some(parent) = expr.parent() {
        if ast::ParenExpr::can_cast(parent.kind()) {
            expr = parent;
            continue;
        }
        return ast::CallExpr::cast(parent)
            .and_then(|call| call.expr())
            .is_some_and(|callee| callee.syntax() == &expr);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_spans_capture_syntax_without_macro_expansion() {
        let source = r####"// ignored_comment()
mod α {
    use crate::dep::{Thing as Alias, factory};
    struct Thing { café: i32 }
    enum OptionLike { Variant }
    trait Demo { fn act(&self); }
    impl Thing {
        fn act(&self) -> Alias { factory::<Alias>() }
    }
    macro_rules! helper { () => { fn ignored_macro() {} } }
    fn r#match(x: Thing) {
        let _ = r###"ignored_string() { }"###;
        let _ = x.café;
        x.act();
        dep::helper!(ignored_payload());
        (dep::factory)();
        dep::r#match();
    }
}"####;
        let result = analyze(source, Edition::Edition2024, 100);
        assert!(!result.parse_failed);
        assert!(!result.limited);
        assert!(
            result
                .sites
                .windows(2)
                .all(|sites| sites[0].byte_start < sites[1].byte_start)
        );
        for site in &result.sites {
            let spelling = &source[site.byte_start..site.byte_end];
            assert_eq!(normalize(spelling), site.name);
            let line = source[..site.byte_start]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count()
                + 1;
            assert_eq!(line, site.line);
            assert!(!site.name.starts_with("ignored"));
        }
        for (role, kind, name, container) in [
            (Role::Definition, "module", "α", None),
            (Role::Definition, "field", "café", Some("Thing")),
            (Role::Definition, "variant", "Variant", Some("OptionLike")),
            (Role::Definition, "method", "act", Some("Demo")),
            (Role::Definition, "import_alias", "Alias", Some("α")),
            (Role::Definition, "macro", "helper", Some("α")),
            (Role::Definition, "function", "match", Some("α")),
            (Role::Reference, "use_path", "Thing", Some("α")),
            (Role::Reference, "type_path", "Alias", Some("act")),
            (Role::Reference, "field", "café", Some("match")),
            (Role::Reference, "method_call", "act", Some("match")),
            (Role::Reference, "macro_call", "helper", Some("match")),
            (Role::Reference, "path_call", "factory", Some("match")),
            (Role::Reference, "path_call", "match", Some("match")),
        ] {
            assert!(
                result.sites.iter().any(|site| {
                    site.role == role
                        && site.kind == kind
                        && site.name == name
                        && site.container.as_deref() == container
                }),
                "missing {role:?} {kind} {name} in {container:?}: {:?}",
                result.sites,
            );
        }
    }

    #[test]
    fn reports_parser_errors_and_limits_independently() {
        let malformed = analyze("fn parsed() {} fn malformed(", Edition::Edition2024, 20);
        assert!(malformed.parsed);
        assert!(malformed.parse_failed);
        assert!(!malformed.limited);
        assert_eq!(malformed.sites[0].name, "parsed");

        let exact = analyze("fn only() {}", Edition::Edition2024, 1);
        assert!(!exact.parse_failed);
        assert!(!exact.limited);

        let capped = analyze("fn first() {} fn second() {}", Edition::Edition2024, 1);
        assert!(!capped.parse_failed);
        assert!(capped.limited);
        assert_eq!(capped.sites.len(), 1);

        let huge_name = format!("fn {}() {{ x(); }}", "é".repeat(129));
        let bounded = analyze(&huge_name, Edition::Edition2024, 20);
        assert!(!bounded.parse_failed);
        assert!(bounded.limited);
        assert_eq!(bounded.sites.len(), 1);
        assert_eq!(bounded.sites[0].name, "x");
        assert_eq!(bounded.sites[0].container, None);
    }

    #[test]
    fn depth_budget_counts_tokens_outside_trivia() {
        let braces = "{".repeat(MAX_GROUP_DEPTH * 2);
        let safe = format!("// {braces}\nfn valid() {{ let _ = \"{braces}\"; }}");
        let valid = analyze(&safe, Edition::Edition2024, 100);
        assert!(!valid.limited);
        assert_eq!(valid.sites[0].name, "valid");

        let deep = format!("fn too_deep() {{ {braces} }}");
        let nested_type = format!("type Deep = {}T{};", "Vec<A,".repeat(130), ">".repeat(130));
        let long_prefix = format!("type Deep = {}T;", "&".repeat(1024));
        for input in [
            deep,
            nested_type,
            long_prefix,
            " ".repeat(MAX_INPUT_BYTES + 1),
        ] {
            let limited = analyze(&input, Edition::Edition2024, 100);
            assert!(!limited.parsed);
            assert!(limited.limited);
            assert!(limited.sites.is_empty());
        }
    }
}

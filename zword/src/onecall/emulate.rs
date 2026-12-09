//! The one-call emulator tools: run a function with arguments
//! (`emulate_function`), or run until an address and show registers and
//! memory there (`emulate_until`). The engine is `crate::emulate`; this
//! module resolves the function, opens the image and its names, and wraps
//! the answer in the one-call envelope.

use anyhow::Result;
use serde_json::{Value, json};

use super::{Detail, Resolution, Session, Subject, hex, resolve};
use crate::emulate::{self, Environment, Render, Request, Unsupported};
use crate::function_index::NameKind;

/// The emulator's command-line options, shared by `emulate` and
/// `emulate-until`.
#[derive(clap::Args, Debug, Clone)]
pub struct EmulateArgs {
    /// An argument by the image's calling convention, repeated in order:
    /// an integer (42, -1, 0x7f), or a buffer placed in emulator memory and
    /// passed as a pointer: str:TEXT (UTF-8 + NUL), wstr:TEXT (UTF-16LE +
    /// NUL), hex:0011ff, buf:N (N zero bytes). At most 16.
    #[arg(long = "arg", allow_hyphen_values = true)]
    pub args: Vec<String>,
    /// Initial register value, NAME=VALUE (rbx=0x10; fs_base and gs_base set
    /// the x86 segment bases, rflags or nzcv the flags). Repeatable.
    #[arg(long = "reg")]
    pub registers: Vec<String>,
    /// Initial memory, 0xADDR=HEX or 0xADDR=str:TEXT; outside every region
    /// it maps a new writable one. Repeatable.
    #[arg(long = "patch")]
    pub patches: Vec<String>,
    /// A stub: NAME_OR_0xADDR=VALUE[,write:ADDR:BYTES]... VALUE is an
    /// integer, arg:N, keep (leave the return register) or stop (end the run
    /// there); ADDR is 0xADDR or arg:N[+0xOFF]; BYTES hex or str:TEXT.
    /// Applies wherever execution reaches that function.
    #[arg(long = "stub")]
    pub stubs: Vec<String>,
    /// Do not use the built-in stubs (memcpy, memmove, memset, memcmp,
    /// strlen, strcmp, strncmp, strcpy, malloc, calloc, free).
    #[arg(long)]
    pub no_builtin_stubs: bool,
    /// What a call that is not emulated or stubbed does: stop (default) or
    /// return:VALUE (record it and return VALUE).
    #[arg(long, default_value = "stop")]
    pub unknown_calls: String,
    /// Instructions to execute at most (1 to 50,000,000).
    #[arg(long, default_value_t = emulate::DEFAULT_MAX_INSTRUCTIONS)]
    pub max_instructions: u64,
    /// Emulated call depth (0 to 64); 0 emulates no callee.
    #[arg(long, default_value_t = emulate::DEFAULT_MAX_DEPTH)]
    pub max_depth: u32,
    /// Distinct bytes the run may write (up to 64 MiB).
    #[arg(long, default_value_t = emulate::DEFAULT_MAX_WRITTEN)]
    pub max_written: u64,
    /// Emulator heap bytes for malloc/calloc (up to 256 MiB).
    #[arg(long, default_value_t = emulate::DEFAULT_HEAP)]
    pub heap: u64,
    /// Stack bytes (4096 to 16 MiB).
    #[arg(long, default_value_t = emulate::DEFAULT_STACK)]
    pub stack: u64,
    /// Keep the last N instructions with the registers each wrote (0 to 256).
    #[arg(long, default_value_t = 0)]
    pub trace: usize,
    /// Host bytes of emulator pages the run may keep (8 MiB to 128 MiB).
    #[arg(long, default_value_t = emulate::DEFAULT_MAX_RESIDENT)]
    pub max_resident: u64,
    /// Wall-clock milliseconds the run may take (up to 120000); 0 takes
    /// 10 seconds, or 2 microseconds an instruction of max-instructions.
    #[arg(long, default_value_t = 0)]
    pub max_wall_ms: u64,
    /// List stack bytes among the memory written.
    #[arg(long)]
    pub include_stack: bool,
    /// Offset among written ranges (rerun with the previous next_offset).
    #[arg(long, default_value_t = 0)]
    pub offset: usize,
    /// Written ranges per page (1 to 64).
    #[arg(long, default_value_t = emulate::DEFAULT_RANGES_PAGE)]
    pub limit: usize,
}

impl EmulateArgs {
    /// The request and reply options these options give.
    pub fn request(&self) -> Result<(Request, Render)> {
        anyhow::ensure!(
            (1..=emulate::MAX_RANGES_PAGE).contains(&self.limit),
            "limit must be between 1 and {}",
            emulate::MAX_RANGES_PAGE
        );
        let request = Request {
            entry: 0,
            args: self
                .args
                .iter()
                .map(|arg| emulate::ArgSpec::parse(arg))
                .collect::<Result<_>>()?,
            registers: self
                .registers
                .iter()
                .map(|text| emulate::parse_register(text))
                .collect::<Result<_>>()?,
            patches: self
                .patches
                .iter()
                .map(|text| emulate::parse_patch(text))
                .collect::<Result<_>>()?,
            stubs: self
                .stubs
                .iter()
                .map(|text| emulate::Stub::parse(text))
                .collect::<Result<_>>()?,
            builtin_stubs: !self.no_builtin_stubs,
            unknown_calls: Some(emulate::UnknownCalls::parse(&self.unknown_calls)?),
            limits: emulate::Limits {
                max_instructions: self.max_instructions,
                max_depth: self.max_depth,
                max_written: self.max_written,
                heap: self.heap,
                stack: self.stack,
                trace: self.trace,
                max_resident: self.max_resident,
                max_wall_ms: self.max_wall_ms,
            },
            until: None,
            views: Vec::new(),
        };
        request.check()?;
        Ok((
            request,
            Render {
                full: false,
                offset: self.offset,
                limit: self.limit,
                include_stack: self.include_stack,
            },
        ))
    }
}

fn text_of(value: &Value, what: &str) -> Result<String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Number(number) => {
            if let Some(unsigned) = number.as_u64() {
                Ok(unsigned.to_string())
            } else if let Some(signed) = number.as_i64() {
                Ok(signed.to_string())
            } else {
                anyhow::bail!("{what}: integers only")
            }
        }
        _ => anyhow::bail!("{what}: a string or an integer"),
    }
}

fn field<'a>(options: &'a Value, key: &str) -> Option<&'a Value> {
    options.get(key).filter(|value| !value.is_null())
}

fn integer(options: &Value, key: &str) -> Result<Option<u64>> {
    match field(options, key) {
        None => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| anyhow::anyhow!("{key} must be a non-negative integer")),
    }
}

fn list<'a>(options: &'a Value, key: &str, most: usize) -> Result<&'a [Value]> {
    match field(options, key) {
        None => Ok(&[]),
        Some(Value::Array(items)) => {
            anyhow::ensure!(items.len() <= most, "{key}: at most {most} entries");
            Ok(items)
        }
        Some(_) => anyhow::bail!("{key} must be an array"),
    }
}

/// The request an MCP call's arguments give: `args`, `registers`,
/// `patches`, `stubs` (objects `{function, return, writes: [{at, bytes |
/// text}]}` or strings in the CLI's form), `builtin_stubs`,
/// `unknown_calls`, the limits, `include_stack`, `offset`, `limit`, and for
/// `emulate_until` `until`, `hit` and `show`.
pub fn request_from_json(options: &Value) -> Result<(Request, Render)> {
    let mut args = Vec::new();
    for value in list(options, "args", emulate::MAX_ARGS)? {
        args.push(emulate::ArgSpec::parse(&text_of(value, "args")?)?);
    }
    let mut registers = Vec::new();
    match field(options, "registers") {
        None => {}
        Some(Value::Object(map)) => {
            anyhow::ensure!(
                map.len() <= emulate::MAX_REGISTERS,
                "registers: at most {}",
                emulate::MAX_REGISTERS
            );
            for (name, value) in map {
                registers.push(emulate::parse_register(&format!(
                    "{name}={}",
                    text_of(value, "registers")?
                ))?);
            }
        }
        Some(_) => anyhow::bail!("registers must be an object of NAME: VALUE"),
    }
    let mut patches = Vec::new();
    for value in list(options, "patches", emulate::MAX_PATCHES)? {
        let text = value
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("patches are strings 0xADDR=HEX"))?;
        patches.push(emulate::parse_patch(text)?);
    }
    let mut stubs = Vec::new();
    for value in list(options, "stubs", emulate::MAX_STUBS)? {
        stubs.push(match value {
            Value::String(text) => emulate::Stub::parse(text)?,
            Value::Object(stub) => {
                let function = stub
                    .get("function")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow::anyhow!("a stub needs function (name or 0xADDR)"))?;
                let returned = match stub.get("return").filter(|value| !value.is_null()) {
                    Some(value) => text_of(value, "stub return")?,
                    None => "0".to_owned(),
                };
                let mut writes = Vec::new();
                for write in list(
                    &Value::Object(stub.clone()),
                    "writes",
                    emulate::MAX_STUB_WRITES,
                )? {
                    let at = write
                        .get("at")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow::anyhow!("a stub write needs at"))?;
                    let bytes = match (
                        write.get("bytes").and_then(Value::as_str),
                        write.get("text").and_then(Value::as_str),
                    ) {
                        (Some(hex), None) => emulate::Stub::write_bytes(hex)?,
                        (None, Some(text)) => emulate::Stub::write_bytes(&format!("str:{text}"))?,
                        _ => anyhow::bail!("a stub write has bytes (hex) or text, not both"),
                    };
                    writes.push((emulate::AddrSpec::parse(at)?, bytes));
                }
                emulate::Stub::new(function, &returned, writes)?
            }
            _ => anyhow::bail!("a stub is an object or a string"),
        });
    }
    let defaults = emulate::Limits::default();
    let limits = emulate::Limits {
        max_instructions: integer(options, "max_instructions")?
            .unwrap_or(defaults.max_instructions),
        max_depth: integer(options, "max_depth")?.map_or(Ok(defaults.max_depth), u32::try_from)?,
        max_written: integer(options, "max_written")?.unwrap_or(defaults.max_written),
        heap: integer(options, "heap")?.unwrap_or(defaults.heap),
        stack: integer(options, "stack")?.unwrap_or(defaults.stack),
        trace: integer(options, "trace")?.map_or(Ok(defaults.trace), usize::try_from)?,
        max_resident: integer(options, "max_resident")?.unwrap_or(defaults.max_resident),
        max_wall_ms: integer(options, "max_wall_ms")?.unwrap_or(defaults.max_wall_ms),
    };
    let unknown_calls = match field(options, "unknown_calls") {
        None => emulate::UnknownCalls::Stop,
        Some(value) => emulate::UnknownCalls::parse(
            value
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("unknown_calls is stop or return:VALUE"))?,
        )?,
    };
    let until = match field(options, "until") {
        None => None,
        Some(value) => {
            let text = value
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("until is a hexadecimal address"))?;
            let address = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .filter(|digits| (1..=16).contains(&digits.len()))
                .and_then(|digits| u64::from_str_radix(digits, 16).ok())
                .ok_or_else(|| anyhow::anyhow!("until is a hexadecimal address, 0x..."))?;
            let hit = integer(options, "hit")?.map_or(Ok(1), u32::try_from)?;
            Some((address, hit))
        }
    };
    let mut views = Vec::new();
    for value in list(options, "show", emulate::MAX_VIEWS)? {
        let text = value
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("show entries are strings ADDR:LEN"))?;
        views.push(emulate::View::parse(text)?);
    }
    let boolean = |key: &str, default: bool| -> Result<bool> {
        match field(options, key) {
            None => Ok(default),
            Some(value) => value
                .as_bool()
                .ok_or_else(|| anyhow::anyhow!("{key} must be true or false")),
        }
    };
    let request = Request {
        entry: 0,
        args,
        registers,
        patches,
        stubs,
        builtin_stubs: boolean("builtin_stubs", true)?,
        unknown_calls: Some(unknown_calls),
        limits,
        until,
        views,
    };
    request.check()?;
    let limit =
        integer(options, "limit")?.map_or(Ok(emulate::DEFAULT_RANGES_PAGE), usize::try_from)?;
    anyhow::ensure!(
        (1..=emulate::MAX_RANGES_PAGE).contains(&limit),
        "limit must be between 1 and {}",
        emulate::MAX_RANGES_PAGE
    );
    Ok((
        request,
        Render {
            full: false,
            offset: integer(options, "offset")?.map_or(Ok(0), usize::try_from)?,
            limit,
            include_stack: boolean("include_stack", false)?,
        },
    ))
}

/// Run `request` (its `entry` is set from `subject`) on the session's image.
pub fn emulate(
    session: &Session<'_>,
    subject: &Subject,
    mut request: Request,
    render: Render,
    detail: Detail,
) -> Result<Value> {
    request.check()?;
    let index = match session.functions(0, 1)? {
        Ok(index) => index,
        Err(response) => return Ok(response),
    };
    let resolved = match resolve(session, &index, subject) {
        Resolution::Found(resolved) => resolved,
        Resolution::Response(response) => return Ok(response),
    };
    let entry = match subject {
        Subject::Address(address) => *address,
        Subject::Name(_) => match resolved.function {
            Some(function) => function.address,
            None => {
                let kinds: Vec<&str> = resolved
                    .targets
                    .iter()
                    .map(|(_, kind)| match kind {
                        NameKind::Import => "import",
                        NameKind::ImportThunk => "import_thunk",
                        NameKind::Data => "data",
                        NameKind::Function => "function",
                    })
                    .collect();
                return Ok(json!({
                    "status": "not_found",
                    "binary_id": session.binary_id,
                    "name": resolved.label,
                    "kinds": kinds,
                    "message": "The name is not a function with code in this image (an import \
                                or data has no code to run). Emulate a function that calls it \
                                and give a stub for this name.",
                }));
            }
        },
    };
    request.entry = entry;
    let (_, image) = match session.image()? {
        Ok(opened) => opened.clone(),
        Err(message) => return Ok(session.unsupported(message)),
    };
    let names = crate::decompile::callees::for_binary(
        session.root,
        session.binary_id,
        Some(image.as_ref()),
    );
    let index_name = |address: u64| {
        index
            .at_entry(address)
            .and_then(|function| index.function_name(&function))
            .map(|name| name.name.to_owned())
    };
    let callee_name = |address: u64| {
        names
            .function(address)
            .map(|(name, _)| name.to_owned())
            .or_else(|| index_name(address))
    };
    let function_start = |address: u64| index.at_entry(address).is_some();
    let slot_name = |address: u64| names.slot(address).map(str::to_owned);
    let import_stub = |address: u64| {
        names
            .function(address)
            .is_some_and(|(_, source)| source == crate::decompile::callees::NameSource::ImportStub)
    };
    let defined = |name: &str| {
        let query = crate::function_index::NameQuery {
            text: name.to_owned(),
            ..Default::default()
        };
        index
            .search(&query)
            .into_iter()
            .map(|ordinal| index.name(ordinal))
            .find(|found| found.kind == NameKind::Function && found.function.is_some())
            .map(|found| found.address)
    };
    let env = Environment {
        image: &image,
        callee_name: &callee_name,
        function_start: &function_start,
        slot_name: &slot_name,
        import_stub: &import_stub,
        defined: &defined,
    };
    let render = Render {
        full: detail == Detail::Full,
        ..render
    };
    let report = match emulate::run(&env, &request, render)? {
        Ok(report) => report,
        Err(Unsupported(message)) => return Ok(session.unsupported(&message)),
    };
    let indexed = index.at_entry(entry);
    let mut function = json!({
        "address": hex(entry),
        "name": callee_name(entry),
        "indexed_start": indexed.is_some(),
    });
    if indexed.is_none() {
        function["note"] = json!(
            "This address is not a function start in the index: the run starts there as asked."
        );
    }
    let mut result = json!({
        "status": report.status,
        "binary_id": session.binary_id,
        "function": function,
    });
    for (key, value) in report.body {
        result[key] = value;
    }
    if detail == Detail::Brief {
        result["detail"] = json!("brief");
    }
    Ok(result)
}

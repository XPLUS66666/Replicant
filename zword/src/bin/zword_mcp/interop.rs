//! Requests of the IDA and Ghidra interchange tools (batch 10, track
//! interop). The logic is in `zword::interop`.

use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;
use zword::{
    annotations::{Source, tools::Writer},
    interop::{ImportOptions, cli::parse_base, model::Format},
};

use super::BinaryRef;

#[derive(Deserialize, JsonSchema)]

pub(crate) struct InteropImportRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// The file to read, under the server's import root: an IDA .idc or
    /// .map, a Ghidra XML export, an nm-style list or CSV. Give file or
    /// text.
    pub file: Option<String>,
    /// The file's content inline (at most 4 MiB), instead of file.
    pub text: Option<String>,
    /// idc, map, ghidra_xml, symbols or csv. Default: detected.
    pub format: Option<String>,
    /// Report what would change; write nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// Hex image base the file's addresses assume, if the file is silent or
    /// wrong.
    pub image_base: Option<String>,
    /// keep (default) or overwrite existing annotations at an address.
    pub on_conflict: Option<String>,
    /// Import although the file looks like another binary's.
    #[serde(default)]
    pub allow_other_binary: bool,
    /// Also keep names equal to the image's own name there.
    #[serde(default)]
    pub keep_observed: bool,
    /// agent (default) or user.
    pub by: Option<String>,
    /// Apply only at this annotation revision.
    pub expected_revision: Option<u64>,
}

impl InteropImportRequest {
    pub fn options(&self) -> anyhow::Result<ImportOptions> {
        Ok(ImportOptions {
            types: Default::default(),
            format: self.format.as_deref().map(Format::parse).transpose()?,
            dry_run: self.dry_run,
            image_base: parse_base(self.image_base.as_deref())?,
            overwrite: match self.on_conflict.as_deref() {
                None | Some("keep") => false,
                Some("overwrite") => true,
                Some(other) => anyhow::bail!("on_conflict must be keep or overwrite, not {other}"),
            },
            allow_other_binary: self.allow_other_binary,
            keep_observed: self.keep_observed,
            writer: Writer {
                by: self
                    .by
                    .as_deref()
                    .map(str::parse)
                    .transpose()?
                    .unwrap_or(Source::Agent),
                author: None,
                expected_revision: self.expected_revision,
            },
        })
    }
}

#[derive(Deserialize, JsonSchema)]

pub(crate) struct InteropExportRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// idapython, ghidra_script, map, symbols or csv.
    pub format: String,
    /// The previous next_offset (bytes).
    pub offset: Option<usize>,
    /// When paging: the first page's revision.
    pub revision: Option<u64>,
}

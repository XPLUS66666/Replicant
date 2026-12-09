use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::fmt;
use std::io::{self, Write};

pub(super) const DEFAULT_REPLY_BYTES: usize = 16 * 1024;
pub(super) const MIN_REPLY_BYTES: usize = 1024;
pub(super) const MAX_REPLY_BYTES: usize = 1536 * 1024;

#[derive(Debug)]
pub(super) struct ReplyBudgetExceeded {
    pub(super) offset: usize,
    pub(super) required_bytes: usize,
    pub(super) budget: usize,
}

impl fmt::Display for ReplyBudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Page at offset {} needs at least {} reply bytes. The budget is {}. Retry at the same offset.",
            self.offset, self.required_bytes, self.budget
        )
    }
}

impl std::error::Error for ReplyBudgetExceeded {}

#[derive(Default)]
struct JsonSize(usize);

impl Write for JsonSize {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("JSON byte length overflow"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_size(value: &Value) -> Result<usize> {
    let mut size = JsonSize::default();
    serde_json::to_writer(&mut size, value)?;
    Ok(size.0)
}

pub(super) fn fit_offset_page(
    mut page: Value,
    rows_key: &str,
    offset: usize,
    budget: usize,
) -> Result<Value> {
    ensure!(rows_key != "next_offset", "invalid paginated row field");
    let mut rows = page
        .get_mut(rows_key)
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .with_context(|| format!("missing paginated {rows_key} array"))?;
    let complete_metadata_size = json_size(&page)?;
    if rows.is_empty() {
        ensure!(
            complete_metadata_size <= budget,
            ReplyBudgetExceeded {
                offset,
                required_bytes: complete_metadata_size,
                budget,
            }
        );
        return Ok(page);
    }

    offset
        .checked_add(rows.len())
        .context("paginated row offset overflow")?;
    let original_cursor = page
        .as_object_mut()
        .context("expected paginated JSON object")?
        .insert("next_offset".to_owned(), Value::from(0));
    let cut_metadata_size = json_size(&page)? - 1;
    let mut rows_size = 0;
    let mut most_rows_that_fit = 0;
    let mut first_row_size = usize::MAX;

    for (index, row) in rows.iter().enumerate() {
        rows_size += json_size(row)? + usize::from(index > 0);
        let keep = index + 1;
        if keep < rows.len() {
            let cursor_size = (offset + keep).ilog10() as usize + 1;
            let candidate_size = cut_metadata_size + rows_size + cursor_size;
            if keep == 1 {
                first_row_size = candidate_size;
            }
            if candidate_size <= budget {
                most_rows_that_fit = keep;
            }
        }
    }

    let complete_size = complete_metadata_size + rows_size;
    if complete_size <= budget {
        page[rows_key] = Value::Array(rows);
        if let Some(cursor) = original_cursor {
            page["next_offset"] = cursor;
        } else {
            page.as_object_mut()
                .context("expected paginated JSON object")?
                .remove("next_offset");
        }
        return Ok(page);
    }

    ensure!(
        most_rows_that_fit != 0,
        ReplyBudgetExceeded {
            offset,
            required_bytes: first_row_size.min(complete_size),
            budget,
        }
    );
    rows.truncate(most_rows_that_fit);
    page[rows_key] = Value::Array(rows);
    page["next_offset"] = Value::from(offset + most_rows_that_fit);
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn encoded_len(page: &Value) -> usize {
        serde_json::to_vec(page).unwrap().len()
    }

    #[test]
    fn full_pages_preserve_optional_and_native_cursors() -> Result<()> {
        for page in [
            json!({"offset": 2, "lines": ["line"], "graph_artifact_id": "pin"}),
            json!({"offset": 2, "lines": ["line"], "next_offset": null}),
            json!({"offset": 2, "lines": ["line"], "next_offset": 37}),
            json!({"offset": 2, "lines": [], "next_offset": null}),
        ] {
            assert_eq!(
                fit_offset_page(page.clone(), "lines", 2, encoded_len(&page))?,
                page
            );
        }
        Ok(())
    }

    #[test]
    fn paging_counts_escaped_utf8_and_cursor_growth_with_whole_rows() -> Result<()> {
        let rows = [
            json!({"text": "雪\n\t\"\\", "source": {"address": "0xffff"}}),
            json!({"text": "café \"🦀\" ", "tokens":[1, 2]}),
            json!({"text": "x".repeat(150)}),
        ];
        let original =
            json!({"offset": 98, "lines": rows, "artifact_id": "pin", "next_offset": null});
        let expected =
            json!({"offset": 98, "lines": rows[..2], "artifact_id": "pin", "next_offset": 100});
        let budget = encoded_len(&expected);
        let result = fit_offset_page(original.clone(), "lines", 98, budget)?;
        assert_eq!(result, expected);
        assert_eq!(encoded_len(&result), budget);

        let shorter = fit_offset_page(original, "lines", 98, budget - 1)?;
        assert_eq!(shorter["lines"], json!(rows[..1]));
        assert_eq!(shorter["next_offset"], 99);
        assert_eq!(shorter["artifact_id"], "pin");

        let tail =
            json!({"offset": 100, "lines": rows[2..], "artifact_id": "pin", "next_offset": null});
        let tail = fit_offset_page(tail.clone(), "lines", 100, encoded_len(&tail))?;
        let reopened = [
            result["lines"].as_array().unwrap(),
            tail["lines"].as_array().unwrap(),
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect::<Vec<_>>();
        assert_eq!(reopened, rows);
        Ok(())
    }

    #[test]
    fn first_row_overflow_keeps_the_original_cursor_and_exact_minimum() {
        let first = json!({"x": "long \"row\" 雪".repeat(250)});
        let original =
            json!({"offset": 99, "rows": [first, false], "artifact_id": "pin", "next_offset": 101});
        let expected =
            json!({"offset": 99, "rows": [first], "artifact_id": "pin", "next_offset": 100});
        let required = encoded_len(&expected);
        let error = fit_offset_page(original, "rows", 99, required - 1).unwrap_err();
        let exceeded = error.downcast_ref::<ReplyBudgetExceeded>().unwrap();
        assert_eq!(exceeded.offset, 99);
        assert_eq!(exceeded.required_bytes, required);
        assert_eq!(exceeded.budget, required - 1);
    }

    #[test]
    fn a_single_terminal_row_and_empty_page_report_the_exact_minimum() {
        for page in [
            json!({"offset": 3, "lines": ["雪"], "artifact_id": "pin"}),
            json!({"offset": 3, "lines": [], "artifact_id": "pin", "next_offset": null}),
        ] {
            let required = encoded_len(&page);
            let error = fit_offset_page(page, "lines", 3, required - 1).unwrap_err();
            let exceeded = error.downcast_ref::<ReplyBudgetExceeded>().unwrap();
            assert_eq!(exceeded.offset, 3);
            assert_eq!(exceeded.required_bytes, required);
        }
    }
}

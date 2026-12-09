use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::valid_pointer;

const MAX_REPORTED_FAILURES: usize = 5;
const MAX_REPORTED_POINTER_CHARS: usize = 160;

type Assertions = BTreeMap<String, Value>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Oracle {
    function_discovery: Assertions,
    semantic_correctness: Assertions,
    source_evidence: Assertions,
    coverage: Assertions,
}

#[derive(Serialize)]
pub(super) struct Assessment {
    pub(super) qualifies: bool,
    execution_ok: bool,
    observation: Option<Value>,
    function_discovery: Gate,
    semantic_correctness: Gate,
    source_evidence: Gate,
    coverage: Gate,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Passed,
    Failed,
    Unavailable,
}

#[derive(Serialize)]
struct Gate {
    status: Status,
    expected: usize,
    matched: usize,
    failures: Vec<Failure>,
}

#[derive(Serialize)]
struct Failure {
    pointer: String,
    reason: FailureReason,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum FailureReason {
    Missing,
    Mismatch,
}

impl Oracle {
    pub(super) fn validate(&self, max_assertions: usize) -> Result<()> {
        let gates = [
            ("function_discovery", &self.function_discovery),
            ("semantic_correctness", &self.semantic_correctness),
            ("source_evidence", &self.source_evidence),
            ("coverage", &self.coverage),
        ];
        let assertion_count: usize = gates.iter().map(|(_, assertions)| assertions.len()).sum();
        ensure!(
            assertion_count <= max_assertions,
            "oracle has {assertion_count} assertions, exceeding the limit of {max_assertions}"
        );
        for (name, assertions) in gates {
            ensure!(!assertions.is_empty(), "oracle gate {name} is empty");
            for pointer in assertions.keys() {
                ensure!(
                    valid_pointer(pointer),
                    "oracle gate {name} has an invalid JSON pointer {:?}",
                    displayed_pointer(pointer)
                );
            }
        }
        Ok(())
    }

    pub(super) fn evaluate(&self, answer: Option<Value>, execution_ok: bool) -> Assessment {
        let function_discovery = Gate::evaluate(&self.function_discovery, answer.as_ref());
        let semantic_correctness = Gate::evaluate(&self.semantic_correctness, answer.as_ref());
        let source_evidence = Gate::evaluate(&self.source_evidence, answer.as_ref());
        let coverage = Gate::evaluate(&self.coverage, answer.as_ref());
        let qualifies = execution_ok
            && [
                &function_discovery,
                &semantic_correctness,
                &source_evidence,
                &coverage,
            ]
            .into_iter()
            .all(|gate| matches!(gate.status, Status::Passed));

        Assessment {
            qualifies,
            execution_ok,
            observation: answer,
            function_discovery,
            semantic_correctness,
            source_evidence,
            coverage,
        }
    }
}

impl Gate {
    fn evaluate(assertions: &Assertions, answer: Option<&Value>) -> Self {
        let mut gate = Self {
            status: Status::Unavailable,
            expected: assertions.len(),
            matched: 0,
            failures: Vec::new(),
        };
        let Some(answer) = answer else {
            return gate;
        };
        for (pointer, expected) in assertions {
            let reason = match answer.pointer(pointer) {
                Some(actual) if actual == expected => {
                    gate.matched += 1;
                    continue;
                }
                Some(_) => FailureReason::Mismatch,
                None => FailureReason::Missing,
            };
            if gate.failures.len() < MAX_REPORTED_FAILURES {
                gate.failures.push(Failure {
                    pointer: displayed_pointer(pointer),
                    reason,
                });
            }
        }
        gate.status = if gate.matched == gate.expected {
            Status::Passed
        } else {
            Status::Failed
        };
        gate
    }
}

fn displayed_pointer(pointer: &str) -> String {
    let mut chars = pointer.chars();
    let mut display: String = chars.by_ref().take(MAX_REPORTED_POINTER_CHARS).collect();
    if chars.next().is_some() {
        display.push('…');
    }
    display
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn oracle() -> Oracle {
        serde_json::from_value(json!({
            "function_discovery": {"/functions/0/name": "main"},
            "semantic_correctness": {"/functions/0/return": 42},
            "source_evidence": {"/evidence/~1file~0": null},
            "coverage": {"/coverage": "complete"}
        }))
        .unwrap()
    }

    fn observation() -> Value {
        json!({
            "functions": [{"name": "main", "return": 42}],
            "evidence": {"/file~": null},
            "coverage": "complete"
        })
    }

    #[test]
    fn applies_shared_expectations_to_each_observation() {
        let oracle = oracle();
        oracle.validate(4).unwrap();
        assert!(oracle.evaluate(Some(observation()), true).qualifies);
        let mut answer = observation();
        answer["functions"][0]["return"] = json!(41);
        let assessment = serde_json::to_value(oracle.evaluate(Some(answer.clone()), true)).unwrap();
        assert_eq!(assessment["qualifies"], false);
        assert_eq!(assessment["observation"], answer);
        assert_eq!(assessment["function_discovery"]["status"], "passed");
        assert_eq!(assessment["semantic_correctness"]["status"], "failed");
        assert_eq!(
            assessment["semantic_correctness"]["failures"],
            json!([{"pointer": "/functions/0/return", "reason": "mismatch"}])
        );
    }

    #[test]
    fn distinguishes_explicit_null_from_missing_pointer() {
        let oracle = oracle();
        let mut answer = observation();
        answer["evidence"] = json!({});
        let assessment = serde_json::to_value(oracle.evaluate(Some(answer), true)).unwrap();
        assert_eq!(assessment["qualifies"], false);
        assert_eq!(
            assessment["source_evidence"]["failures"],
            json!([{"pointer": "/evidence/~1file~0", "reason": "missing"}])
        );
    }

    #[test]
    fn requires_successful_execution_and_an_observation() {
        let oracle = oracle();
        let answer = observation();
        let failed = serde_json::to_value(oracle.evaluate(Some(answer.clone()), false)).unwrap();
        assert_eq!(failed["qualifies"], false);
        assert_eq!(failed["execution_ok"], false);
        assert_eq!(failed["observation"], answer);
        assert_eq!(failed["coverage"]["status"], "passed");
        let unavailable = serde_json::to_value(oracle.evaluate(None, true)).unwrap();
        assert_eq!(unavailable["qualifies"], false);
        assert_eq!(unavailable["coverage"]["status"], "unavailable");
    }

    #[test]
    fn rejects_invalid_oracle_configuration() {
        let mut oracle = oracle();
        assert!(oracle.validate(3).is_err());
        for invalid in ["fragment", "#/fragment", "/dangling~", "/bad~2"] {
            oracle.coverage = BTreeMap::from([(invalid.into(), json!(true))]);
            assert!(oracle.validate(4).is_err());
        }
        oracle.coverage.clear();
        assert!(oracle.validate(4).is_err());
        assert!(
            serde_json::from_value::<Oracle>(json!({
                "function_discovery": {},
                "semantic_correctness": {},
                "source_evidence": {},
                "coverage": {},
                "unknown": {}
            }))
            .is_err()
        );
    }
}

//! Data Reduction Utilities
//!
//! Extracts universal data-reduction parameters (`jq_filter`, `columns`)
//! from tool arguments for server-side output filtering before returning
//! results to the LLM.

use serde::Deserialize;

use crate::error::BridgeError;
use crate::error::Result;

/// Universal data reduction parameters extracted from tool arguments.
///
/// Extracted from the raw JSON before tool-specific argument parsing
/// so these keys don't cause deserialization errors.
#[derive(Debug, Default, Deserialize)]
pub struct DataReductionArgs {
    /// jq filter expression for JSON output (requires `jq` feature).
    /// Example: `.[] | {name, status}`
    #[cfg(feature = "jq")]
    pub jq_filter: Option<String>,

    /// yq filter expression for YAML output (requires `jq` feature).
    /// Same syntax as jq, applied after parsing YAML to a generic value tree.
    /// Example: `.all.children.webservers.hosts | keys`
    #[cfg(feature = "jq")]
    pub yq_filter: Option<String>,

    /// Column filter for tabular output.
    /// Case-insensitive header match; unknown columns are silently ignored.
    /// Example: `["NAME", "STATUS", "CPU"]`
    pub columns: Option<Vec<String>>,

    /// Maximum number of data rows to return (header always kept).
    /// Applied after column filtering.
    pub limit: Option<u64>,

    /// Output format for jq/yq filter results. `"json"` (default) returns
    /// jaq-native JSON serialization. `"tsv"` writes each result as one
    /// row for maximum token efficiency: the elements of an array, or the
    /// values of an object in key order, joined by tabs, each value escaped
    /// as jq's `@tsv` does (`crate::domain::tsv`).
    #[cfg(feature = "jq")]
    pub output_format: Option<String>,
}

impl DataReductionArgs {
    /// Extract data reduction params from a JSON value, removing them
    /// so they don't interfere with tool-specific argument parsing.
    ///
    /// `limit` is removed only when it is an integer, i.e. a row limit. Any
    /// other value stays in the object: seven tools declare `limit` as an
    /// Ansible host pattern, and a tool that declares nothing of that name
    /// refuses it through `deny_unknown_fields`. Known gap: an integer is
    /// always taken as a row limit, so a purely numeric host pattern cannot
    /// reach those seven from the CLI (which converts `limit=5` to an integer)
    /// or as a JSON number; a JSON string `"5"` reaches them intact.
    ///
    /// # Errors
    ///
    /// When the binary is built WITHOUT the `jq` feature and the caller
    /// supplied `jq_filter`, `yq_filter`, or `output_format`, returns
    /// `BridgeError::McpInvalidRequest` instead of silently ignoring the
    /// param — the model must not believe its filter was applied. Also
    /// errors when `limit` is present and `0`: the schema declares
    /// `"minimum": 1`, and every `cap_*` helper treats `0` as "keep
    /// nothing" rather than "no limit", so a silent pass-through would
    /// return an empty result with nothing to say why.
    pub fn extract(value: &mut serde_json::Value) -> Result<Self> {
        let Some(obj) = value.as_object_mut() else {
            return Ok(Self::default());
        };

        #[cfg(not(feature = "jq"))]
        for key in ["jq_filter", "yq_filter", "output_format"] {
            if obj.contains_key(key) {
                return Err(BridgeError::McpInvalidRequest(format!(
                    "'{key}' is not available: this bridge-mcp binary was built \
                     without the 'jq' feature. Use 'columns' (tabular output) or \
                     'limit' instead, or rebuild with --features full."
                )));
            }
        }

        #[cfg(feature = "jq")]
        let jq_filter = obj
            .remove("jq_filter")
            .and_then(|v| v.as_str().map(String::from));

        #[cfg(feature = "jq")]
        let yq_filter = obj
            .remove("yq_filter")
            .and_then(|v| v.as_str().map(String::from));

        let columns = obj.remove("columns").and_then(|v| {
            v.as_array().map(|arr| {
                arr.iter()
                    .filter_map(|item| item.as_str().map(String::from))
                    .collect()
            })
        });

        // `limit` is looked at before it is taken. Seven tools declare their
        // own `limit: Option<String>` (an Ansible host pattern, not a row
        // count) — four AWX plus three ansible; removing the key whatever its
        // value stripped `limit=webservers` from the object before the tool
        // could read it, and the job ran on the whole inventory. Only a value
        // this reduction can use as a row limit is consumed; anything else
        // stays in the object, where the tool that declares it reads it. On a
        // tool that declares no `limit` of its own, what refuses it depends on
        // the output kind: `deny_unknown_fields` for a tool the reduction
        // schema applies to, `reject_unknown_args` for a `RawText` one.
        let limit = match obj.get("limit").and_then(serde_json::Value::as_u64) {
            Some(0) => {
                return Err(BridgeError::McpInvalidRequest(
                    "limit must be at least 1".to_string(),
                ));
            }
            Some(n) => {
                obj.remove("limit");
                Some(n)
            }
            None => None,
        };

        #[cfg(feature = "jq")]
        let output_format = obj
            .remove("output_format")
            .and_then(|v| v.as_str().map(String::from));

        Ok(Self {
            #[cfg(feature = "jq")]
            jq_filter,
            #[cfg(feature = "jq")]
            yq_filter,
            columns,
            limit,
            #[cfg(feature = "jq")]
            output_format,
        })
    }

    /// Returns true if no data reduction is requested.
    pub fn is_empty(&self) -> bool {
        #[cfg(feature = "jq")]
        if self.jq_filter.is_some() {
            return false;
        }
        #[cfg(feature = "jq")]
        if self.yq_filter.is_some() {
            return false;
        }
        if self.columns.is_some() {
            return false;
        }
        if self.limit.is_some() {
            return false;
        }
        true
    }

    /// Returns true if TSV output format was requested.
    #[cfg(feature = "jq")]
    #[must_use]
    pub fn wants_tsv(&self) -> bool {
        self.output_format
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("tsv"))
    }

    /// Names of the reduction params actually supplied on this call,
    /// in a stable order (`jq_filter`, `yq_filter`, `output_format`, columns, limit).
    /// Used by metrics to measure per-param adoption, and recorded in the audit
    /// event's `reduction` field.
    #[must_use]
    pub fn used_params(&self) -> Vec<&'static str> {
        let mut used = Vec::new();
        #[cfg(feature = "jq")]
        {
            if self.jq_filter.is_some() {
                used.push("jq_filter");
            }
            if self.yq_filter.is_some() {
                used.push("yq_filter");
            }
            if self.output_format.is_some() {
                used.push("output_format");
            }
        }
        if self.columns.is_some() {
            used.push("columns");
        }
        if self.limit.is_some() {
            used.push("limit");
        }
        used
    }

    /// [`Self::extract`] plus the guard every handler must apply: a reduction
    /// param the tool's `OutputKind` cannot use is an error, not a no-op.
    /// `extract` removes `columns` and the filters whatever their value (and
    /// `limit` when it is an integer), so `deny_unknown_fields` never sees
    /// them; a Json tool given `columns=[...]` returned the full output with
    /// nothing to say why.
    ///
    /// # Errors
    ///
    /// Everything [`Self::extract`] returns, plus
    /// `BridgeError::McpInvalidRequest` naming the unsupported param.
    pub fn extract_for(
        value: &mut serde_json::Value,
        tool_name: &str,
        kind: crate::domain::output_kind::OutputKind,
    ) -> Result<Self> {
        let dr = Self::extract(value)?;
        let provided = dr.used_params();
        crate::domain::arg_validation::reject_unsupported_reduction(tool_name, kind, &provided)?;
        Ok(dr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_empty() {
        let mut v = serde_json::json!({"host": "prod"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert!(args.is_empty());
        assert!(v.get("host").is_some());
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_extract_jq_filter() {
        let mut v = serde_json::json!({"host": "prod", "jq_filter": ".[] | {name}"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert_eq!(args.jq_filter.as_deref(), Some(".[] | {name}"));
        assert!(v.get("jq_filter").is_none());
        assert!(v.get("host").is_some());
    }

    #[test]
    fn extract_leaves_a_non_integer_limit_in_the_object() {
        for value in [
            serde_json::json!("webservers"),
            serde_json::json!("host1:host2"),
            serde_json::json!("5"),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!(null),
            serde_json::json!([1]),
        ] {
            let mut v = serde_json::json!({"host": "prod", "limit": value.clone()});
            let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
            assert_eq!(args.limit, None, "{value} is not a row limit");
            assert!(
                !args.used_params().contains(&"limit"),
                "{value} must not be reported as a used reduction param"
            );
            assert_eq!(
                v.get("limit"),
                Some(&value),
                "{value} must stay for the tool that declares it"
            );
        }
    }

    #[test]
    fn extract_takes_an_integer_limit_out_of_the_object() {
        let mut v = serde_json::json!({"host": "prod", "limit": 5});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert_eq!(args.limit, Some(5));
        assert!(v.get("limit").is_none());
        assert!(v.get("host").is_some());
    }

    #[test]
    fn extract_still_rejects_a_zero_limit() {
        let mut v = serde_json::json!({"host": "prod", "limit": 0});
        let err = DataReductionArgs::extract(&mut v).expect_err("limit 0 must be refused");
        assert!(
            err.to_string().contains("limit must be at least 1"),
            "{err}"
        );
    }

    #[test]
    fn extract_for_does_not_refuse_a_limit_it_did_not_consume() {
        // A RawText tool does not support `limit` as a reduction, so offering
        // it to `reject_unsupported_reduction` would refuse. A host pattern is
        // not consumed, so it must not be offered to that guard.
        let mut v = serde_json::json!({"template_id": 42, "limit": "webservers"});
        let args = DataReductionArgs::extract_for(
            &mut v,
            "ssh_awx_job_launch",
            crate::domain::output_kind::OutputKind::RawText,
        )
        .expect("a host pattern is not a reduction param");
        assert_eq!(args.used_params(), [] as [&str; 0]);
        assert_eq!(v["limit"], "webservers");
    }

    #[test]
    fn test_extract_non_object() {
        let mut v = serde_json::json!("string");
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert!(args.is_empty());
    }

    #[cfg(not(feature = "jq"))]
    #[test]
    fn test_extract_jq_param_without_feature_is_error() {
        let mut v = serde_json::json!({"host": "prod", "jq_filter": ".name"});
        let err = DataReductionArgs::extract(&mut v).unwrap_err().to_string();
        assert!(err.contains("'jq' feature"), "got: {err}");
        assert!(
            err.contains("columns"),
            "must suggest working fallbacks: {err}"
        );
    }

    #[cfg(not(feature = "jq"))]
    #[test]
    fn test_extract_output_format_without_feature_is_error() {
        let mut v = serde_json::json!({"output_format": "tsv"});
        assert!(DataReductionArgs::extract(&mut v).is_err());
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_is_empty_with_filter() {
        let mut v = serde_json::json!({"jq_filter": ".name"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert!(!args.is_empty());
    }

    #[test]
    fn test_extract_columns() {
        let mut v = serde_json::json!({"host": "prod", "columns": ["NAME", "STATUS"]});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert_eq!(
            args.columns.as_deref(),
            Some(&["NAME".to_string(), "STATUS".to_string()][..])
        );
        assert!(v.get("columns").is_none());
        assert!(v.get("host").is_some());
    }

    #[test]
    fn test_is_empty_with_columns() {
        let mut v = serde_json::json!({"columns": ["PID"]});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert!(!args.is_empty());
    }

    #[test]
    fn test_extract_columns_non_string_items_ignored() {
        let mut v = serde_json::json!({"columns": ["NAME", 42, "STATUS", null]});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        let cols = args.columns.unwrap();
        assert_eq!(cols, vec!["NAME", "STATUS"]);
    }

    #[test]
    fn test_extract_columns_not_array() {
        let mut v = serde_json::json!({"columns": "NAME"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert!(args.columns.is_none());
    }

    #[test]
    fn test_extract_limit() {
        let mut v = serde_json::json!({"host": "prod", "limit": 10});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert_eq!(args.limit, Some(10));
        assert!(v.get("limit").is_none());
        assert!(v.get("host").is_some());
    }

    #[test]
    fn test_is_empty_with_limit() {
        let mut v = serde_json::json!({"limit": 5});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert!(!args.is_empty());
    }

    #[test]
    fn test_extract_limit_zero_is_rejected() {
        let mut v = serde_json::json!({"limit": 0});
        let err = DataReductionArgs::extract(&mut v).unwrap_err().to_string();
        assert!(err.contains("limit"), "got: {err}");
    }

    #[test]
    fn test_extract_limit_one_is_accepted() {
        let mut v = serde_json::json!({"limit": 1});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert_eq!(args.limit, Some(1));
    }

    #[test]
    fn test_extract_limit_not_integer() {
        let mut v = serde_json::json!({"limit": "ten"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert!(args.limit.is_none());
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_extract_yq_filter() {
        let mut v = serde_json::json!({"host": "prod", "yq_filter": ".all.children | keys"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert_eq!(args.yq_filter.as_deref(), Some(".all.children | keys"));
        assert!(v.get("yq_filter").is_none());
        assert!(v.get("host").is_some());
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_is_empty_with_yq_filter() {
        let mut v = serde_json::json!({"yq_filter": ".name"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert!(!args.is_empty());
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_extract_output_format_tsv() {
        let mut v = serde_json::json!({"output_format": "tsv"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert_eq!(args.output_format.as_deref(), Some("tsv"));
        assert!(args.wants_tsv());
        assert!(v.get("output_format").is_none());
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_wants_tsv_case_insensitive() {
        let mut v = serde_json::json!({"output_format": "TSV"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert!(args.wants_tsv());
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_wants_tsv_default_false() {
        let v = serde_json::json!({});
        let mut v = v;
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert!(!args.wants_tsv());
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_wants_tsv_json_format() {
        let mut v = serde_json::json!({"output_format": "json"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert!(!args.wants_tsv());
    }

    #[test]
    fn test_used_params_empty() {
        let mut v = serde_json::json!({"host": "prod"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert_eq!(args.used_params(), [] as [&str; 0]);
    }

    #[test]
    fn test_used_params_columns_and_limit() {
        let mut v = serde_json::json!({"columns": ["NAME"], "limit": 5});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert_eq!(args.used_params(), vec!["columns", "limit"]);
    }

    #[cfg(feature = "jq")]
    #[test]
    fn test_used_params_jq_and_tsv() {
        let mut v = serde_json::json!({"jq_filter": ".x", "output_format": "tsv"});
        let args = DataReductionArgs::extract(&mut v).expect("extract must succeed");
        assert_eq!(args.used_params(), vec!["jq_filter", "output_format"]);
    }

    #[test]
    fn extract_for_rejects_a_param_the_kind_cannot_use() {
        use crate::domain::output_kind::OutputKind;
        let mut v = serde_json::json!({"host": "h", "columns": ["NAME"]});
        let err = DataReductionArgs::extract_for(&mut v, "ssh_awx_jobs", OutputKind::Json)
            .expect_err("columns is not a Json reduction");
        let msg = err.to_string();
        assert!(
            msg.contains("columns") && msg.contains("ssh_awx_jobs"),
            "{msg}"
        );
    }

    #[test]
    fn extract_for_accepts_and_strips_supported_params() {
        use crate::domain::output_kind::OutputKind;
        let mut v = serde_json::json!({"host": "h", "limit": 3});
        let dr = DataReductionArgs::extract_for(&mut v, "ssh_awx_jobs", OutputKind::Json)
            .expect("limit is a Json reduction");
        assert_eq!(dr.limit, Some(3));
        assert!(v.get("limit").is_none());
    }
}

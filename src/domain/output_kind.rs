//! Output Kind Classification
//!
//! Declares the expected output format of a tool, enabling type-aware
//! data reduction (jq filtering for JSON, column selection for tabular)
//! and schema injection (only expose relevant params per tool).

/// Declares the expected output format of a tool.
///
/// Used by `StandardToolHandler` to:
/// 1. Inject the right data-reduction params into the tool schema
///    (`jq_filter` for JSON, `columns` for tabular, both for auto).
/// 2. Apply the correct reduction pipeline at runtime.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OutputKind {
    /// Raw text passthrough — no data reduction available.
    #[default]
    RawText,

    /// Columnar CLI output — supports `columns` filter.
    ///
    /// For tools whose commands produce fixed-width columnar text
    /// (like `ps`, `df`, `ss`).
    Tabular,

    /// Guaranteed JSON output — supports `jq_filter`.
    ///
    /// For tools whose commands always return JSON.
    Json,

    /// Guaranteed YAML output — supports `yq_filter`.
    ///
    /// For tools whose commands always return YAML (e.g., kubectl/helm
    /// with `-o yaml`, ansible-navigator, ansible-inventory --yaml).
    /// At runtime the YAML is parsed via serde-saphyr to a generic value
    /// tree and the same jaq-core engine is used to filter it.
    Yaml,

    /// Output may be JSON or tabular depending on parameters —
    /// supports both `jq_filter` and `columns`.
    ///
    /// At runtime the pipeline tries JSON first, then falls back to tabular.
    Auto,
}

impl OutputKind {
    /// Whether this kind supports `jq_filter`.
    #[must_use]
    pub const fn supports_jq(&self) -> bool {
        matches!(self, Self::Json | Self::Auto)
    }

    /// Whether this kind supports `yq_filter`.
    #[must_use]
    pub const fn supports_yq(&self) -> bool {
        matches!(self, Self::Yaml | Self::Auto)
    }

    /// Whether this kind supports `columns`.
    #[must_use]
    pub const fn supports_columns(&self) -> bool {
        matches!(self, Self::Tabular | Self::Auto)
    }

    /// Whether this kind supports `limit`.
    #[must_use]
    pub const fn supports_limit(&self) -> bool {
        matches!(self, Self::Tabular | Self::Auto | Self::Json | Self::Yaml)
    }

    /// Human-readable reduction-strategy hint for this kind.
    ///
    /// Used by `describe-tool` (CLI) and schema metadata to tell the
    /// AI consumer exactly which data-reduction params to use and how.
    ///
    /// The `Json`/`Yaml`/`Auto` arms have `jq`-feature and no-`jq` variants:
    /// binaries built without the `jq` feature reject `jq_filter`/`yq_filter`
    /// (see `DataReductionArgs::extract`), so this hint must never recommend
    /// a param that would hard-error on that build.
    #[must_use]
    pub const fn strategy_hint(&self) -> &'static str {
        match self {
            Self::RawText => {
                "None (raw text output). Use save_output=/path/to/file to persist \
                 full untruncated output (refused over Streamable HTTP); truncated \
                 results return an output_id for pagination via ssh_output_fetch."
            }
            Self::Tabular => {
                "Tabular — use columns=[\"A\",\"B\"] to pick fields and limit=N to \
                 cap rows. Header is always preserved."
            }
            Self::Json => {
                #[cfg(feature = "jq")]
                {
                    "JSON — use jq_filter='.field' to extract only what you need and \
                     output_format='tsv' for 60-80% token savings on list-shaped data. \
                     Example: jq_filter='.items[] | [.name, .status]' output_format=tsv."
                }
                #[cfg(not(feature = "jq"))]
                {
                    "JSON — use limit=N to cap top-level array elements server-side; \
                     for the full output use save_output=/path/to/file (refused over \
                     Streamable HTTP) or paginate via ssh_output_fetch."
                }
            }
            Self::Yaml => {
                #[cfg(feature = "jq")]
                {
                    "YAML — use yq_filter='.field' (jaq engine over parsed YAML) and \
                     output_format='tsv' for list-shaped data."
                }
                #[cfg(not(feature = "jq"))]
                {
                    "YAML — no server-side filter without the 'jq' build feature; use \
                     save_output=/path/to/file (refused over Streamable HTTP) or \
                     paginate via ssh_output_fetch for the full output."
                }
            }
            Self::Auto => {
                #[cfg(feature = "jq")]
                {
                    "Auto-detect JSON, YAML or tabular at runtime — accepts all \
                     reduction params (jq_filter for JSON output, yq_filter for YAML \
                     output, columns and limit for tabular, output_format). JSON is \
                     tried first, then YAML, then tabular."
                }
                #[cfg(not(feature = "jq"))]
                {
                    "Auto-detect JSON, YAML or tabular at runtime — use \
                     columns=[\"A\",\"B\"] to pick fields and limit=N to cap \
                     rows/items server-side."
                }
            }
        }
    }

    /// Short, actionable remediation appended to truncation messages.
    ///
    /// Unlike [`Self::strategy_hint`] (schema/describe-tool documentation),
    /// this is injected into the tool RESPONSE when output was truncated,
    /// so the model learns the server-side alternative to pagination at
    /// the exact moment it needs it. `RawText` has no reduction params,
    /// hence `None`.
    #[must_use]
    pub const fn truncation_tip(&self) -> Option<&'static str> {
        match self {
            Self::RawText => None,
            Self::Tabular => Some(
                "re-run with columns=[\"COL1\",\"COL2\"] and limit=N to keep \
                 only the fields you need (filtered server-side, before truncation)",
            ),
            Self::Json => Some({
                #[cfg(feature = "jq")]
                {
                    "re-run with jq_filter='.field' (add output_format=\"tsv\" for \
                     array results) to extract only what you need server-side"
                }
                #[cfg(not(feature = "jq"))]
                {
                    "re-run with limit=N to cap top-level array elements, or \
                     save_output=/path/to/file (refused over Streamable HTTP; \
                     paginate via ssh_output_fetch) for the full output server-side"
                }
            }),
            Self::Yaml => Some({
                #[cfg(feature = "jq")]
                {
                    "re-run with yq_filter='.field' (add output_format=\"tsv\" for \
                     array results) to extract only what you need server-side"
                }
                #[cfg(not(feature = "jq"))]
                {
                    "re-run with save_output=/path/to/file (refused over Streamable \
                     HTTP; paginate via ssh_output_fetch) for the full output \
                     server-side — yq_filter requires a build with the 'jq' feature"
                }
            }),
            Self::Auto => Some({
                #[cfg(feature = "jq")]
                {
                    "re-run with jq_filter='...' (JSON output), yq_filter='...' \
                     (YAML output) or columns=[...] and limit=N (tabular output) to \
                     reduce the output server-side"
                }
                #[cfg(not(feature = "jq"))]
                {
                    "re-run with columns=[...] and limit=N to reduce the output \
                     server-side"
                }
            }),
        }
    }

    /// Short compact marker for list-tools output ("jq+tsv", "cols", "—", …).
    #[must_use]
    pub const fn short_marker(&self) -> &'static str {
        match self {
            Self::RawText => "—",
            Self::Tabular => "cols",
            Self::Json => "jq+tsv",
            Self::Yaml => "yq+tsv",
            Self::Auto => "*",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_is_raw_text() {
        assert_eq!(OutputKind::default(), OutputKind::RawText);
    }

    #[test]
    fn test_supports_jq() {
        assert!(!OutputKind::RawText.supports_jq());
        assert!(!OutputKind::Tabular.supports_jq());
        assert!(OutputKind::Json.supports_jq());
        assert!(!OutputKind::Yaml.supports_jq());
        assert!(OutputKind::Auto.supports_jq());
    }

    #[test]
    fn test_supports_yq() {
        assert!(!OutputKind::RawText.supports_yq());
        assert!(!OutputKind::Tabular.supports_yq());
        assert!(!OutputKind::Json.supports_yq());
        assert!(OutputKind::Yaml.supports_yq());
        assert!(OutputKind::Auto.supports_yq());
    }

    #[cfg(feature = "jq")]
    #[test]
    fn auto_hint_mentions_yq() {
        assert!(OutputKind::Auto.strategy_hint().contains("yq_filter"));
    }

    #[test]
    fn test_supports_columns() {
        assert!(!OutputKind::RawText.supports_columns());
        assert!(OutputKind::Tabular.supports_columns());
        assert!(!OutputKind::Json.supports_columns());
        assert!(!OutputKind::Yaml.supports_columns());
        assert!(OutputKind::Auto.supports_columns());
    }

    #[test]
    fn test_supports_limit() {
        assert!(!OutputKind::RawText.supports_limit());
        assert!(OutputKind::Tabular.supports_limit());
        assert!(OutputKind::Json.supports_limit());
        assert!(OutputKind::Yaml.supports_limit());
        assert!(OutputKind::Auto.supports_limit());
    }

    #[test]
    fn test_debug_display() {
        assert_eq!(format!("{:?}", OutputKind::Auto), "Auto");
    }

    #[test]
    fn test_clone_copy() {
        let kind = OutputKind::Json;
        let cloned = kind;
        assert_eq!(kind, cloned);
    }

    #[test]
    fn test_strategy_hint_mentions_expected_params() {
        assert!(OutputKind::RawText.strategy_hint().contains("save_output"));
        assert!(
            OutputKind::RawText
                .strategy_hint()
                .contains("ssh_output_fetch")
        );
        assert!(OutputKind::Tabular.strategy_hint().contains("columns"));
        assert!(OutputKind::Tabular.strategy_hint().contains("limit"));

        #[cfg(feature = "jq")]
        {
            assert!(OutputKind::Json.strategy_hint().contains("jq_filter"));
            assert!(OutputKind::Json.strategy_hint().contains("tsv"));
            assert!(OutputKind::Yaml.strategy_hint().contains("yq_filter"));
            assert!(OutputKind::Auto.strategy_hint().contains("jq_filter"));
            assert!(OutputKind::Auto.strategy_hint().contains("columns"));
        }
        #[cfg(not(feature = "jq"))]
        {
            // No-jq builds must never recommend jq_filter/yq_filter — they'd
            // hard-error at runtime (DataReductionArgs::extract).
            assert!(!OutputKind::Json.strategy_hint().contains("jq_filter"));
            assert!(OutputKind::Json.strategy_hint().contains("limit"));
            assert!(!OutputKind::Yaml.strategy_hint().contains("yq_filter"));
            assert!(OutputKind::Yaml.strategy_hint().contains("save_output"));
            assert!(!OutputKind::Auto.strategy_hint().contains("jq_filter"));
            assert!(OutputKind::Auto.strategy_hint().contains("columns"));
        }
    }

    #[test]
    fn test_short_marker() {
        assert_eq!(OutputKind::RawText.short_marker(), "—");
        assert_eq!(OutputKind::Tabular.short_marker(), "cols");
        assert_eq!(OutputKind::Json.short_marker(), "jq+tsv");
        assert_eq!(OutputKind::Yaml.short_marker(), "yq+tsv");
        assert_eq!(OutputKind::Auto.short_marker(), "*");
    }

    #[test]
    fn test_truncation_tip_per_kind() {
        assert!(OutputKind::RawText.truncation_tip().is_none());
        assert!(
            OutputKind::Tabular
                .truncation_tip()
                .is_some_and(|t| t.contains("columns") && t.contains("limit"))
        );

        #[cfg(feature = "jq")]
        {
            assert!(
                OutputKind::Json
                    .truncation_tip()
                    .is_some_and(|t| t.contains("jq_filter"))
            );
            assert!(
                OutputKind::Yaml
                    .truncation_tip()
                    .is_some_and(|t| t.contains("yq_filter"))
            );
            assert!(
                OutputKind::Auto
                    .truncation_tip()
                    .is_some_and(|t| t.contains("jq_filter") && t.contains("columns"))
            );
        }
        #[cfg(not(feature = "jq"))]
        {
            // No-jq builds must never recommend jq_filter/yq_filter — they'd
            // hard-error at runtime (DataReductionArgs::extract).
            assert!(
                OutputKind::Json
                    .truncation_tip()
                    .is_some_and(|t| !t.contains("jq_filter") && t.contains("limit"))
            );
            // Yaml's tip may name yq_filter only to explain it needs the
            // 'jq' build feature — it must not be offered as a ready-to-use
            // recommendation the way the jq-feature variant does.
            assert!(
                OutputKind::Yaml
                    .truncation_tip()
                    .is_some_and(|t| t.contains("save_output") && t.contains("'jq' feature"))
            );
            assert!(
                OutputKind::Auto
                    .truncation_tip()
                    .is_some_and(|t| !t.contains("jq_filter") && t.contains("columns"))
            );
        }
    }
}

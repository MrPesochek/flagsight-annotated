use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid YAML: {0}")]
    Yaml(#[from] serde_norway::Error),
    #[error("invalid flag_regex: {0}")]
    FlagRegex(regex::Error),
    #[error("{}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"))]
    Invalid(Vec<RuleProblem>),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleProblem {
    #[error("rule `{rule}`: unknown feature `{feature}`")]
    UnknownFeature { rule: String, feature: String },
    #[error("rule `{rule}`: bad regex for `{feature}`: {message}")]
    BadRegex {
        rule: String,
        feature: String,
        message: String,
    },
    #[error("rule `{rule}`: operator `{op}` needs a {expected} value for `{feature}`")]
    WrongValue {
        rule: String,
        feature: String,
        op: &'static str,
        expected: &'static str,
    },
    #[error("rule `{rule}` is defined twice")]
    Duplicate { rule: String },
}

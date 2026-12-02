use thiserror::Error;

/// Domain-level errors independent of storage or Windows API implementations.
#[derive(Debug, Error)]
pub enum DomainError {
    #[error("invalid path: {0}")]
    InvalidPath(String),

    #[error("entity not found: {0}")]
    NotFound(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("guardrail violation: cannot block immutable rule '{0}'")]
    ImmutableGuardrail(String),

    #[error("repository error: {0}")]
    Repository(String),

    #[error("engine error: {0}")]
    Engine(String),
}

pub type DomainResult<T> = Result<T, DomainError>;

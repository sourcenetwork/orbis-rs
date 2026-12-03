use crate::error::{GrpcErrorClassification, GrpcServiceError};
use thiserror::Error;

/// Ring-governance related errors
#[derive(Error, Debug)]
pub enum GovernanceError {
    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Ring not found: {0}")]
    RingNotFound(String),

    #[error("Protocol error: {0}")]
    ProtocolError(String),

    #[error("Storage error: {0}")]
    Storage(String),

    #[error("Signing error: {0}")]
    Signing(String),

    #[error("Chain submission error: {0}")]
    Chain(String),

    #[error("{0}")]
    SystemTime(String),
}

impl GrpcServiceError for GovernanceError {
    const SERVICE: &'static str = "governance";

    fn classification(&self) -> GrpcErrorClassification {
        use tonic::Code;
        use tracing::Level;

        match self {
            GovernanceError::Unauthorized(_) => {
                GrpcErrorClassification::new(Code::Unauthenticated, Level::TRACE, false)
            }
            GovernanceError::InvalidInput(_) => {
                GrpcErrorClassification::new(Code::InvalidArgument, Level::TRACE, false)
            }
            GovernanceError::RingNotFound(_) => {
                GrpcErrorClassification::new(Code::NotFound, Level::TRACE, false)
            }
            GovernanceError::ProtocolError(_) => {
                GrpcErrorClassification::new(Code::FailedPrecondition, Level::WARN, true)
            }
            GovernanceError::SystemTime(_) => {
                GrpcErrorClassification::new(Code::Internal, Level::ERROR, false)
            }
            GovernanceError::Storage(_)
            | GovernanceError::Signing(_)
            | GovernanceError::Chain(_) => {
                GrpcErrorClassification::new(Code::Internal, Level::ERROR, true)
            }
        }
    }
}

impl From<GovernanceError> for tonic::Status {
    fn from(error: GovernanceError) -> Self {
        error.into_status()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::GrpcServiceError;
    use tonic::Code;
    use tracing::Level;

    #[test]
    fn classifies_every_governance_error_variant() {
        let cases = vec![
            (
                GovernanceError::Unauthorized("test".into()),
                Code::Unauthenticated,
                Level::TRACE,
                false,
            ),
            (
                GovernanceError::InvalidInput("test".into()),
                Code::InvalidArgument,
                Level::TRACE,
                false,
            ),
            (
                GovernanceError::RingNotFound("test".into()),
                Code::NotFound,
                Level::TRACE,
                false,
            ),
            (
                GovernanceError::ProtocolError("test".into()),
                Code::FailedPrecondition,
                Level::WARN,
                true,
            ),
            (
                GovernanceError::SystemTime("test".into()),
                Code::Internal,
                Level::ERROR,
                false,
            ),
            (
                GovernanceError::Storage("test".into()),
                Code::Internal,
                Level::ERROR,
                true,
            ),
            (
                GovernanceError::Signing("test".into()),
                Code::Internal,
                Level::ERROR,
                true,
            ),
            (
                GovernanceError::Chain("test".into()),
                Code::Internal,
                Level::ERROR,
                true,
            ),
        ];

        for (error, code, level, record_failure) in cases {
            let classification = error.classification();
            assert_eq!(classification.code, code, "{error}");
            assert_eq!(classification.level, level, "{error}");
            assert_eq!(classification.record_failure, record_failure, "{error}");
        }
    }
}

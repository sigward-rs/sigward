use sigward_models::SigwardError;
use thiserror::Error;

/// Database layer error type.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),

    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    #[error("record not found: {0}")]
    NotFound(String),

    #[error("unique constraint violation: {0}")]
    Conflict(String),

    #[error("invalid database state: {0}")]
    InvalidData(String),
}

impl DbError {
    /// Inspects a `sqlx::Error` and maps PostgreSQL `23505` unique violations to `DbError::Conflict`.
    pub fn from_sqlx_with_conflict(err: sqlx::Error, context: impl Into<String>) -> Self {
        if let sqlx::Error::Database(ref db_err) = err {
            if db_err.code().as_deref() == Some("23505") {
                return DbError::Conflict(format!("{}: {}", context.into(), db_err.message()));
            }
        }
        DbError::Sqlx(err)
    }
}

impl From<DbError> for SigwardError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::NotFound(msg) => SigwardError::NotFound(msg),
            DbError::Conflict(msg) => SigwardError::Conflict(msg),
            DbError::InvalidData(msg) => SigwardError::Internal(msg),
            DbError::Sqlx(e) => SigwardError::Database(e.to_string()),
            DbError::Migration(e) => SigwardError::Database(e.to_string()),
        }
    }
}

pub type DbResult<T> = Result<T, DbError>;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum VexilError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("key error: {0}")]
    Key(String),
    #[error("signature error: {0}")]
    Signature(String),
    #[error("http error: {0}")]
    Http(String),
}

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

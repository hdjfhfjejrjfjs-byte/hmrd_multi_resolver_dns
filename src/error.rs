use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MultiDnsError {
    #[error("multidns: no resolvers registered")]
    NoResolvers,
    #[error("multidns: all resolvers failed: {0}")]
    AllResolversFailed(String),
    #[error("multidns: packet too short for a DNS message")]
    ShortPacket,
    #[error("multidns: malformed DNS packet: {0}")]
    BadPacket(String),
    #[error("multidns: manager closed")]
    Closed,
    #[error("multidns: canceled")]
    Canceled,
    #[error("multidns: deadline exceeded")]
    Timeout,
    #[error("doh: rate limited (status {0})")]
    RateLimited(u16),
    #[error("doh: server error (status {0})")]
    ServerError(u16),
    #[error("multidns: upstream rcode {0}")]
    UpstreamRcode(u8),
    #[error("multidns: configuration error: {0}")]
    Config(String),
    #[error("multidns: I/O error: {0}")]
    Io(#[from] io::Error),
}

impl MultiDnsError {
    pub fn is_timeout(&self) -> bool {
        match self {
            Self::Timeout => true,
            Self::Io(e) => matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            _ => false,
        }
    }

    pub fn is_canceled(&self) -> bool {
        matches!(self, Self::Canceled)
    }
}

impl From<MultiDnsError> for io::Error {
    fn from(err: MultiDnsError) -> Self {
        match err {
            MultiDnsError::Io(e) => e,
            MultiDnsError::Timeout => io::Error::new(io::ErrorKind::TimedOut, err.to_string()),
            MultiDnsError::Closed => io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()),
            other => io::Error::other(other.to_string()),
        }
    }
}

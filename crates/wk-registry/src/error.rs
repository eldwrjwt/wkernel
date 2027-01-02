use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// The key, value or an intermediate path component does not exist.
    NotFound,
    /// Enumeration index past the end.
    NoMoreEntries,
    /// The id refers to a key that has been deleted.
    KeyDeleted,
    /// The id refers to a key whose hive was unloaded.
    HiveUnloaded,
    /// The id was never handed out by this registry.
    InvalidKeyId,
    AlreadyExists,
    /// The key has subkeys, or is a hive root.
    CannotDelete,
    /// A non-volatile key cannot be created below a volatile one.
    ChildMustBeVolatile,
    AccessDenied,
    /// Empty name, embedded separator, or a path of the wrong kind.
    InvalidName,
    NameTooLong,
    /// More than 512 levels of keys.
    TooDeep,
    /// Symbolic links did not resolve within 64 hops.
    TooManyLinks,
    InvalidParameter,
    /// The file is not a primary hive of a supported version.
    NotRegistryFile,
    /// A structure inside a hive or overlay is malformed.
    Corrupt,
    /// The overlay was written for a different hive.
    OverlayMismatch,
    /// A hive is mounted inside the one being unloaded.
    HiveBusy,
    /// Key or value table is full.
    InsufficientResources,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// The NTSTATUS a system call would normally return for this error.
    pub const fn ntstatus(self) -> u32 {
        match self {
            Error::NotFound => 0xC000_0034,
            Error::NoMoreEntries => 0x8000_001A,
            Error::KeyDeleted => 0xC000_017C,
            Error::HiveUnloaded => 0xC000_0425,
            Error::InvalidKeyId => 0xC000_0008,
            Error::AlreadyExists => 0xC000_0035,
            Error::CannotDelete | Error::HiveBusy => 0xC000_0121,
            Error::ChildMustBeVolatile => 0xC000_0181,
            Error::AccessDenied => 0xC000_0022,
            Error::InvalidName => 0xC000_0033,
            Error::NameTooLong => 0xC000_0106,
            Error::TooManyLinks => 0xC000_0034,
            Error::InvalidParameter | Error::TooDeep => 0xC000_000D,
            Error::NotRegistryFile => 0xC000_015C,
            Error::Corrupt | Error::OverlayMismatch => 0xC000_014C,
            Error::InsufficientResources => 0xC000_009A,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?} (NTSTATUS {:#010x})", self.ntstatus())
    }
}

impl std::error::Error for Error {}

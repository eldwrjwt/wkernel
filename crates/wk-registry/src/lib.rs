//! Storage layer of the wkernel configuration manager.
//!
//! [`Hive`] reads pristine `regf` files lazily. [`Registry`] mounts hives into
//! one tree, layers in-memory modifications over them, and serialises those
//! modifications to an overlay that can be reapplied to the same hive later.
//! Hive files are never written.

mod delta;
mod error;
mod name;
mod overlay;
pub mod regf;
mod registry;

pub use error::{Error, Result};
pub use name::{upcase, utf16, Name};
pub use overlay::write_file_atomic;
pub use regf::{Hive, empty_hive};
pub use registry::{
    notify, CreateOptions, Disposition, KeyId, KeyInfo, Registry, SubkeyInfo, Value, REG_LINK,
};

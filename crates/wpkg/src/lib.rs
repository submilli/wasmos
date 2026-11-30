//! `wpkg` — package manager library for WasmOS (`linux/wasm64` OCI packages).

pub(crate) mod archive;
pub mod db;
pub mod model;
pub mod oci;
pub mod ops;
pub mod transport;
pub(crate) mod wasm_abi;

pub use crate::db::PkgDb;
pub use crate::model::PkgSpec;
pub use crate::oci::{OciClient, PulledPackage, PulledPackageStream};
pub use crate::ops::Wpkg;
pub use crate::transport::{
    HashingLimitReader, RegistryTransport, TransportResponse, UreqTransport,
};

//! `atakit-verifierd`: peer session verification over HTTP.
//!
//! Each verification uses caller-selected registry records or signed packs.
//! Evidence comes from a live Portal or a caller-supplied session bundle.
//! The caller owns admission, key exchange and trust renewal.

pub mod config;
pub mod destination;
pub mod server;
#[cfg(unix)]
mod socket;

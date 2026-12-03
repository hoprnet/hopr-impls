//! A complete, file-oriented dump of the graph.
//!
//! The sampled reporter behind [`ChannelGraph::state`](crate::ChannelGraph::state) keeps a handful of local
//! edges inside a fixed byte budget. This module is the other half: [`ChannelGraph::archive`] captures
//! every edge incident to this node, plus every edge that changed since a watermark, or the whole graph,
//! and [`GraphArchive::write_ndjson`] writes it as NDJSON to any [`Write`](std::io::Write).
//!
//! The graph does no file handling and holds no compressor: the host decides where the bytes go, wraps
//! the writer in a compressor, and schedules the dumps. Capture takes the same locks as the sampled
//! reporter, in the same order, so a host runs it the same way: off the async executor, for example in
//! `spawn_blocking`.
//!
//! ```rust
//! use hopr_api::{OffchainKeypair, types::crypto::prelude::Keypair};
//! use hopr_network_graph::{ChannelGraph, archive::Selection};
//!
//! # fn main() -> std::io::Result<()> {
//! let graph = ChannelGraph::new(*OffchainKeypair::from_secret(&[7; 32]).expect("a valid secret").public());
//! let archive = graph.archive(Selection::Full);
//!
//! let mut bytes = Vec::new();
//! archive.write_ndjson(&mut bytes)?;
//! assert!(bytes.starts_with(b"{\"record\":\"header\""));
//! # Ok(())
//! # }
//! ```

mod capture;
mod dump;
mod encode;
mod row;

pub use capture::{ArchiveKind, GraphArchive, Selection};
pub use dump::{DEFAULT_FREQUENCY, DumpConfig, DumpConfigError, FREQUENCY_VAR, MAX_FREQUENCY, MIN_FREQUENCY, PATH_VAR};
pub use encode::SCHEMA_VERSION;
pub use row::{ArchiveEdge, ArchiveExtras, ArchiveNode, GraphObservation};

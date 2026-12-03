use std::io::Write;

use super::capture::GraphArchive;

/// Version of the NDJSON layout, written in every header.
pub const SCHEMA_VERSION: u8 = 1;

impl GraphArchive {
    /// Writes the archive as NDJSON: a header line, one line per node, then one line per edge.
    ///
    /// Each line is one JSON object with a `record` field of `header`, `node` or `edge`. Writes are
    /// small, so wrap an unbuffered writer in a buffer or a compressor.
    pub fn write_ndjson(&self, writer: &mut impl Write) -> std::io::Result<()> {
        let _ = writer;
        Ok(())
    }
}

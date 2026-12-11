use std::io::Write;

use serde::Serialize;

use super::{
    capture::{ArchiveKind, GraphArchive},
    row::{ArchiveEdge, ArchiveNode},
};

/// Version of the NDJSON layout, written in every header.
pub const SCHEMA_VERSION: u8 = 1;

/// One line of the stream, tagged by `record`.
#[derive(Serialize)]
#[serde(tag = "record", rename_all = "snake_case")]
enum Line<'a> {
    Header(Header<'a>),
    Node(&'a ArchiveNode),
    Edge(&'a ArchiveEdge),
}

#[derive(Serialize)]
struct Header<'a> {
    schema_version: u8,
    kind: ArchiveKind,
    me: String,
    collected_at_ms: u64,
    since_ms: Option<u64>,
    local_node_present: bool,
    ticket_face_value: &'a Option<String>,
    edge_penalty: f64,
    min_ack_rate: f64,
    graph_node_count: usize,
    graph_edge_count: usize,
    node_count: usize,
    edge_count: usize,
}

/// Milliseconds since the Unix epoch, which stays exact when a consumer reads the number as a double.
fn millis(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn write_line(writer: &mut impl Write, line: &Line<'_>) -> std::io::Result<()> {
    serde_json::to_writer(&mut *writer, line).map_err(std::io::Error::from)?;
    writer.write_all(b"\n")
}

impl GraphArchive {
    /// Writes the archive as NDJSON: a header line, one line per node, then one line per edge.
    ///
    /// Each line is one JSON object with a `record` field of `header`, `node` or `edge`. A value that is
    /// not finite is written as `null`. Writes are small, so wrap an unbuffered writer in a buffer or a
    /// compressor.
    ///
    /// # Errors
    ///
    /// Returns the first error of the writer. The stream is then incomplete and must be discarded.
    pub fn write_ndjson(&self, writer: &mut impl Write) -> std::io::Result<()> {
        let header = Header {
            schema_version: SCHEMA_VERSION,
            kind: self.kind,
            me: self.me.to_string(),
            collected_at_ms: millis(self.captured_at),
            since_ms: self.since.map(millis),
            local_node_present: self.local_node_present,
            ticket_face_value: &self.ticket_face_value,
            edge_penalty: self.edge_penalty,
            min_ack_rate: self.min_ack_rate,
            graph_node_count: self.graph_node_count,
            graph_edge_count: self.graph_edge_count,
            node_count: self.nodes.len(),
            edge_count: self.edges.len(),
        };
        write_line(writer, &Line::Header(header))?;
        for node in &self.nodes {
            write_line(writer, &Line::Node(node))?;
        }
        for edge in &self.edges {
            write_line(writer, &Line::Edge(edge))?;
        }
        Ok(())
    }
}

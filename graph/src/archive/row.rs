use serde::Serialize;

pub use crate::diagnostics::GraphObservation;

/// One node of an archive, addressed by `n` from the edge rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ArchiveNode {
    /// Position in the archive's node list.
    pub n: usize,
    /// The node's public key.
    pub key: String,
}

/// The diagnostic components of an edge that [`GraphObservation`] leaves out. `None` is unobserved.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ArchiveExtras {
    /// Probe outcomes recorded on the direct link, successful or not.
    pub immediate_probe_samples: Option<u64>,
    /// Probe outcomes recorded over the relayed route.
    pub intermediate_probe_samples: Option<u64>,
    /// How often the edge was recorded as disconnected.
    pub disconnects: Option<u64>,
    /// Whether the graph has judged the relay at the end of the edge dead. `None` without an intermediate stream.
    pub is_starved: Option<bool>,
    /// Share of loopbacks over the edge that returned within the loopback window. `Some(0.0)` means loops crossed
    /// it and none returned.
    pub loopback_rate: Option<f64>,
    /// How real traffic over the edge is coming back, relative to its own best, or `None` without traffic.
    pub traffic_rate: Option<f64>,
    /// The edge's SURB delivery, relative to its own best, discounted when it just collapsed.
    pub surb_delivery_rate: Option<f64>,
    /// How the most recent SURB slices compare with the full window; below 1 means delivery fell off lately.
    pub surb_trend: Option<f64>,
}

/// One directed edge of an archive, between two nodes named by index.
#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct ArchiveEdge {
    /// Index of the source node in the archive's node list.
    pub src: usize,
    /// Index of the destination node in the archive's node list.
    pub dst: usize,
    #[serde(flatten)]
    pub observation: GraphObservation,
    #[serde(flatten)]
    pub extras: ArchiveExtras,
}

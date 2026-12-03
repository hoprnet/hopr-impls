use serde::Serialize;

pub use crate::diagnostics::GraphObservation;

/// One node of an archive, addressed by `n` from the edge rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ArchiveNode {
    pub n: usize,
    pub key: String,
}

/// The diagnostic components of an edge that [`GraphObservation`] leaves out. `None` is unobserved.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ArchiveExtras {
    /// Probe outcomes recorded on the direct link, successful or not.
    pub immediate_probe_samples: Option<u64>,
    /// Probe outcomes recorded over the relayed route.
    pub intermediate_probe_samples: Option<u64>,
    /// How often the edge was recorded as disconnected.
    pub disconnects: Option<u64>,
    /// Whether the graph has judged the relay at the end of the edge dead. `None` without an intermediate stream.
    pub is_starved: Option<bool>,
    pub loopback_rate: Option<f64>,
    pub traffic_rate: Option<f64>,
    pub surb_delivery_rate: Option<f64>,
    pub surb_trend: Option<f64>,
}

/// One directed edge of an archive, between two nodes named by index.
#[derive(Clone, Debug, Serialize)]
pub struct ArchiveEdge {
    pub src: usize,
    pub dst: usize,
    #[serde(flatten)]
    pub observation: GraphObservation,
    #[serde(flatten)]
    pub extras: ArchiveExtras,
}

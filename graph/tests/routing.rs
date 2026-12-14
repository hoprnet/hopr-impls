//! Path selection across every hop count HOPR supports, forward and returning.
//!
//! Sections follow the protocol rather than the code: what a 0-hop path is allowed to require, what
//! a relayed path must require, and where the two differ. Citations are to the RFC summary.

mod common;

use std::{
    collections::{BTreeSet, HashSet},
    num::NonZeroUsize,
};

use common::{HEALTHY_FIRST, HEALTHY_LAST, Net, relayed};
use hopr_api::{
    graph::{NetworkGraphTraverse, function::EdgeValueFn},
    types::internal::routing::RoutingOptions,
};
use hopr_network_graph::{DEFAULT_EDGE_PENALTY, DEFAULT_MIN_ACK_RATE};

/// A linear network `me → r1 → r2 → r3 → exit`, every edge funded and probed.
///
/// One topology serves every hop count, so a test that asserts "3 hops" is asserting the selector
/// picked a length rather than that only one length was available.
const LINE: &str = r#"{
  "me": "me",
  "ticket_face_value": 100,
  "edges": [
    { "from": "me", "to": "r1",   "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "r1", "to": "r2",   "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "r2", "to": "r3",   "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "r3", "to": "r4",   "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "r4", "to": "exit", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "r3", "to": "exit", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "me", "to": "r2",   "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "me", "to": "r3",   "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "me", "to": "exit", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "r1", "to": "exit", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "r2", "to": "exit", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "r2", "to": "me",   "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 },
    { "from": "r2", "to": "r1",   "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30, "packets": 10, "acks": 10 }
  ]
}"#;

// ── Forward paths, 0 through n hops ──────────────────────────────────────

#[test]
fn zero_hop_should_route_directly_with_no_relay() -> anyhow::Result<()> {
    let net = Net::from_json(LINE)?;
    let routes = net.forward("exit", 0);

    // The path body is empty: `me` is the source and `exit` the destination, so there is nothing
    // between them to name.
    assert_eq!(routes.names(), vec![Vec::<String>::new()], "a 0-hop path has no relays");
    Ok(())
}

#[test]
fn zero_hop_needs_no_channel_on_its_only_edge() -> anyhow::Result<()> {
    // RFC-0004 / summary §6.1: the final hop of a path needs no payment channel, and for a 0-hop
    // path the only edge *is* the final hop. Connectivity alone must suffice.
    let net = Net::from_json(
        r#"{
      "me": "me",
      "edges": [ { "from": "me", "to": "exit", "connected": true, "latency_ms": 20 } ]
    }"#,
    )?;

    assert_eq!(
        net.forward("exit", 0).len(),
        1,
        "a channel-less direct edge must still be routable"
    );
    Ok(())
}

#[test]
fn one_hop_should_route_through_a_single_relay() -> anyhow::Result<()> {
    let net = Net::from_json(LINE)?;
    let routes = net.forward("exit", 1);

    assert_eq!(
        routes.names(),
        vec![vec!["r1"], vec!["r2"], vec!["r3"]],
        "every funded relay with a channel onward is a candidate"
    );
    Ok(())
}

#[test]
fn two_hop_should_route_through_two_relays() -> anyhow::Result<()> {
    let net = Net::from_json(LINE)?;
    let routes = net.forward("exit", 2);

    assert!(
        routes.names().contains(&vec!["r1".to_string(), "r2".to_string()]),
        "me→r1→r2→exit is available, got {:?}",
        routes.names()
    );
    assert!(
        routes.0.iter().all(|(hops, _)| hops.len() == 2),
        "a 2-hop request must yield exactly two relays per path"
    );
    Ok(())
}

#[test]
fn three_hop_should_route_through_the_maximum_relays() -> anyhow::Result<()> {
    let net = Net::from_json(LINE)?;
    let routes = net.forward("exit", 3);

    assert_eq!(
        routes.names(),
        vec![vec!["r1", "r2", "r3"], vec!["r2", "r3", "r4"]],
        "both 3-relay chains the topology admits are offered"
    );
    assert!(
        routes
            .0
            .iter()
            .all(|(hops, _)| hops.len() == RoutingOptions::MAX_INTERMEDIATE_HOPS),
        "every path at the limit carries exactly that many relays"
    );
    Ok(())
}

#[test]
fn beyond_the_routable_hop_limit_should_yield_nothing() -> anyhow::Result<()> {
    // The packet format carries at most `MAX_INTERMEDIATE_HOPS` relays. `LINE` holds more relays
    // than that on purpose: were it exactly the limit, the emptiness below would come from running
    // out of nodes and the test would pass with the limit removed entirely.
    let net = Net::from_json(LINE)?;

    assert!(
        !net.forward("exit", RoutingOptions::MAX_INTERMEDIATE_HOPS).is_empty(),
        "the topology must be able to supply a path at the limit, or the contrast proves nothing"
    );
    assert!(
        net.forward("exit", RoutingOptions::MAX_INTERMEDIATE_HOPS + 1)
            .is_empty(),
        "a request above the packet format's limit must produce no candidates"
    );
    Ok(())
}

#[test]
fn a_path_must_never_repeat_a_node() -> anyhow::Result<()> {
    // Simple paths only: a repeated relay would both waste a hop and let one node correlate the
    // packet with itself. `LINE` carries back-edges (`r2→me`, `r2→r1`) so that a traversal willing
    // to revisit would have somewhere to go — without them these assertions hold for any
    // implementation whatsoever.
    let net = Net::from_json(LINE)?;

    let mut inspected = 0;
    for hops in 0..=RoutingOptions::MAX_INTERMEDIATE_HOPS {
        for (path, _) in net.forward("exit", hops).0 {
            inspected += 1;
            let mut unique = path.clone();
            unique.sort();
            unique.dedup();
            assert_eq!(unique.len(), path.len(), "path {path:?} repeats a node");
            assert!(
                !path.contains(&"me".to_string()),
                "path {path:?} routes back through me"
            );
            assert!(
                !path.contains(&"exit".to_string()),
                "path {path:?} names the destination as a relay"
            );
        }
    }
    assert!(
        inspected > 0,
        "no paths were inspected, so nothing above was actually checked"
    );
    Ok(())
}

// ── First edge: connectivity and funding ─────────────────────────────────

#[test]
fn a_relayed_path_requires_a_funded_first_edge() -> anyhow::Result<()> {
    // Unlike the 0-hop case, the first edge of a relayed path is not final: the relay issues a
    // ticket on it, so it needs a channel with enough balance for the hops that remain.
    let net = Net::from_json(&relayed(
        r#"{ "from": "me", "to": "r1", "connected": true, "latency_ms": 20, "relayed_ms": 30 }"#,
        HEALTHY_LAST,
    ))?;

    assert!(
        net.forward("exit", 1).is_empty(),
        "an unfunded first edge cannot carry a relayed path"
    );
    Ok(())
}

#[test]
fn a_relayed_path_requires_a_reachable_first_edge() -> anyhow::Result<()> {
    let net = Net::from_json(&relayed(
        r#"{ "from": "me", "to": "r1", "connected": false, "balance": 100000, "relayed_ms": 30 }"#,
        HEALTHY_LAST,
    ))?;

    assert!(
        net.forward("exit", 1).is_empty(),
        "a first hop observed to be unreachable cannot start a path"
    );
    Ok(())
}

#[test]
fn an_unchecked_first_edge_stays_selectable() -> anyhow::Result<()> {
    // The counterpart to the test above. "Never checked" is not "down": excluding it would stop the
    // edge carrying traffic, and the acknowledgement evidence that traffic produces.
    //
    // The immediate stream here exists because packets were acknowledged over it, not because it
    // was probed — which is precisely how connectivity comes to be unknown on a live edge.
    let net = Net::from_json(&relayed(
        r#"{ "from": "me", "to": "r1", "balance": 100000, "packets": 10, "acks": 10 }"#,
        HEALTHY_LAST,
    ))?;

    assert_eq!(
        net.forward("exit", 1).len(),
        1,
        "an unchecked but funded and acknowledging first hop must remain a candidate"
    );
    Ok(())
}

#[test]
fn a_wholly_unobserved_first_edge_is_not_a_data_path_candidate() -> anyhow::Result<()> {
    // An edge known only from the chain — an open channel, never touched by transport — has no
    // immediate stream at all and is not selectable. That is not a starvation trap: the neighbour
    // prober walks every node in the graph rather than only nodes on selected paths, so such an
    // edge is measured regardless of whether data paths pick it (summary §6.2).
    let net = Net::from_json(&relayed(
        r#"{ "from": "me", "to": "r1", "balance": 100000 }"#,
        HEALTHY_LAST,
    ))?;

    assert!(
        net.forward("exit", 1).is_empty(),
        "a first hop with no transport observation whatsoever cannot start a path"
    );
    Ok(())
}

// ── Last edge ────────────────────────────────────────────────────────────

#[test]
fn the_last_edge_of_a_relayed_path_needs_no_channel() -> anyhow::Result<()> {
    // Same rule as the 0-hop case, one position along: `r1 → exit` is final, so the absence of a
    // balance there must not disqualify the path.
    let net = Net::from_json(&relayed(
        HEALTHY_FIRST,
        r#"{ "from": "r1", "to": "exit", "connected": true, "latency_ms": 20, "relayed_ms": 30 }"#,
    ))?;

    assert_eq!(
        net.forward("exit", 1).len(),
        1,
        "an unfunded final hop is expected, not disqualifying"
    );
    Ok(())
}

// ── Return paths ─────────────────────────────────────────────────────────

#[test]
fn a_return_path_must_come_home_over_a_reachable_edge() -> anyhow::Result<()> {
    // The return path ends at `me`, so its last edge is one we receive on and must be reachable —
    // the mirror of the forward case, where the last edge merely has to exist.
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "exit", "to": "r1", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30 },
        { "from": "r1",   "to": "me", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30 }
      ]
    }"#,
    )?;

    assert_eq!(
        net.returning("exit", 1).names(),
        vec![vec!["r1"]],
        "a reachable closing edge makes the return path usable"
    );
    Ok(())
}

#[test]
fn a_return_path_over_an_unreachable_closing_edge_is_rejected() -> anyhow::Result<()> {
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "exit", "to": "r1", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30 },
        { "from": "r1",   "to": "me", "connected": false, "balance": 100000, "relayed_ms": 30 }
      ]
    }"#,
    )?;

    assert!(
        net.returning("exit", 1).is_empty(),
        "a reply cannot arrive over an edge observed to be down"
    );
    Ok(())
}

#[test]
fn channels_are_directional_so_a_forward_path_does_not_imply_a_return_one() -> anyhow::Result<()> {
    // Summary §3.1: `a→b` and `b→a` are separate channels. A network wired only outbound must
    // support forward paths and no return paths at all.
    let net = Net::from_json(&relayed(HEALTHY_FIRST, HEALTHY_LAST))?;

    assert_eq!(net.forward("exit", 1).len(), 1, "the outbound direction is wired");
    assert!(
        net.returning("exit", 1).is_empty(),
        "the reverse direction has no channels, so no return path exists"
    );
    Ok(())
}

#[test]
fn a_return_path_over_an_unchecked_closing_edge_is_rejected() -> anyhow::Result<()> {
    // The mirror of `an_unchecked_closing_edge_still_permits_the_loop`: a probe loop is deliberately
    // permissive about a closing edge nobody has checked, because probing is how it becomes checked.
    // Committing a reply to one is a different matter, and the two policies must not be conflated.
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "exit", "to": "r1", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 30 },
        { "from": "r1",   "to": "me", "balance": 100000 }
      ]
    }"#,
    )?;

    assert!(
        net.returning("exit", 1).is_empty(),
        "a reply cannot be committed to an edge we have never shown reachable"
    );
    Ok(())
}

// ── Randomized graph walking ─────────────────────────────────────────────

/// Builds a JSON topology with healthy, equal-weight edges so every randomization assertion tests
/// edge-order shuffling rather than score differences.
fn healthy_topology(edges: &[(String, String)]) -> String {
    let entries: Vec<String> = edges
        .iter()
        .map(|(from, to)| {
            format!(
                r#"{{ "from": "{from}", "to": "{to}", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 20, "packets": 10, "acks": 10 }}"#
            )
        })
        .collect();
    format!(
        r#"{{ "me": "me", "ticket_face_value": 100, "edges": [{}] }}"#,
        entries.join(",")
    )
}

fn forward_value_fn(hops: usize) -> EdgeValueFn<f64, hopr_network_graph::Observations> {
    EdgeValueFn::forward(
        NonZeroUsize::new(hops + 1).expect("hops + 1 is non-zero"),
        DEFAULT_EDGE_PENALTY,
        DEFAULT_MIN_ACK_RATE,
        Some(100u64.into()),
    )
}

#[test]
fn bounded_simple_paths_should_return_same_set_in_non_deterministic_order_when_below_limit() -> anyhow::Result<()> {
    // 4 first hops x 5 second hops = 20 distinct 2-hop paths (< take_count of 100).
    let mut edges = Vec::new();
    for a in 0..4 {
        let a_name = format!("a{a}");
        edges.push(("me".to_string(), a_name.clone()));
        for b in 0..5 {
            let b_name = format!("b{b}");
            edges.push((a_name.clone(), b_name.clone()));
        }
    }
    for b in 0..5 {
        edges.push((format!("b{b}"), "exit".to_string()));
    }

    let net = Net::from_json(&healthy_topology(&edges))?;
    let me = net.key("me");
    let exit = net.key("exit");

    let mut canonical_set: Option<BTreeSet<Vec<String>>> = None;
    let mut seen_orders: HashSet<Vec<Vec<String>>> = HashSet::new();

    for _ in 0..10 {
        let raw = net.graph.simple_paths(&me, &exit, 3, Some(100), forward_value_fn(2));
        let ordered: Vec<Vec<String>> = raw
            .into_iter()
            .map(|(nodes, ..)| nodes.iter().map(|k| net.name(k)).collect())
            .collect();
        let set: BTreeSet<Vec<String>> = ordered.iter().cloned().collect();

        assert_eq!(ordered.len(), 20, "all 20 paths must be returned when below limit");
        assert_eq!(set.len(), 20, "returned paths must be distinct");
        if let Some(expected) = &canonical_set {
            assert_eq!(&set, expected, "every call must return the same path set");
        } else {
            canonical_set = Some(set);
        }
        seen_orders.insert(ordered);
    }

    assert!(
        seen_orders.len() > 1,
        "repeated walks over the same small graph must not return a deterministic order"
    );
    Ok(())
}

/// Whether any two results order the paths they both hold differently.
///
/// Comparing whole results would pass for a traversal that sorts every result: different subsets
/// make different vectors whatever the order. Restricted to the shared paths, a fixed sort order
/// gives the same sequence every time, so only a traversal that varies the order can differ.
fn orders_differ_on_shared_paths(results: &[Vec<Vec<String>>]) -> bool {
    let shared = |from: &[Vec<String>], other: &[Vec<String>]| -> Vec<Vec<String>> {
        from.iter().filter(|path| other.contains(path)).cloned().collect()
    };
    results.iter().enumerate().any(|(i, left)| {
        results[i + 1..]
            .iter()
            .any(|right| shared(left, right) != shared(right, left))
    })
}

#[test]
fn bounded_simple_paths_should_yield_different_subsets_and_orders_on_high_variability_graph() -> anyhow::Result<()> {
    // 16 first hops x 16 second hops = 256 distinct 2-hop paths (> take_count of 100).
    let mut edges = Vec::new();
    for a in 0..16 {
        let a_name = format!("a{a}");
        edges.push(("me".to_string(), a_name.clone()));
        for b in 0..16 {
            edges.push((a_name.clone(), format!("b{b}")));
        }
    }
    for b in 0..16 {
        edges.push((format!("b{b}"), "exit".to_string()));
    }

    let net = Net::from_json(&healthy_topology(&edges))?;
    let me = net.key("me");
    let exit = net.key("exit");

    let mut p2p_sets: HashSet<BTreeSet<Vec<String>>> = HashSet::new();
    let mut p2p_orders: Vec<Vec<Vec<String>>> = Vec::new();
    let mut any_dst_sets: HashSet<BTreeSet<Vec<String>>> = HashSet::new();
    let mut any_dst_orders: Vec<Vec<Vec<String>>> = Vec::new();

    for _ in 0..8 {
        let p2p: Vec<Vec<String>> = net
            .graph
            .simple_paths(&me, &exit, 3, Some(100), forward_value_fn(2))
            .into_iter()
            .map(|(nodes, ..)| nodes.iter().map(|k| net.name(k)).collect())
            .collect();
        assert_eq!(p2p.len(), 100, "simple_paths must honor take_count=100");
        let p2p_set: BTreeSet<_> = p2p.iter().cloned().collect();
        assert_eq!(p2p_set.len(), 100, "simple_paths must return 100 distinct paths");
        p2p_sets.insert(p2p_set);
        p2p_orders.push(p2p);

        let any_dst: Vec<Vec<String>> = net
            .graph
            .simple_paths_from(&me, 3, Some(100), forward_value_fn(2))
            .into_iter()
            .map(|(nodes, ..)| nodes.iter().map(|k| net.name(k)).collect())
            .collect();
        assert_eq!(any_dst.len(), 100, "simple_paths_from must honor take_count=100");
        let any_dst_set: BTreeSet<_> = any_dst.iter().cloned().collect();
        assert_eq!(
            any_dst_set.len(),
            100,
            "simple_paths_from must return 100 distinct paths"
        );
        any_dst_sets.insert(any_dst_set);
        any_dst_orders.push(any_dst);
    }

    assert!(
        p2p_sets.len() > 1,
        "high-variability simple_paths(take_count=100) must sample different path subsets across calls"
    );
    assert!(
        orders_differ_on_shared_paths(&p2p_orders),
        "high-variability simple_paths(take_count=100) must vary path order across calls"
    );
    assert!(
        any_dst_sets.len() > 1,
        "high-variability simple_paths_from(take_count=100) must sample different path subsets across calls"
    );
    assert!(
        orders_differ_on_shared_paths(&any_dst_orders),
        "high-variability simple_paths_from(take_count=100) must vary path order across calls"
    );
    Ok(())
}

#[test]
fn bounded_simple_paths_should_randomize_deeper_hops_even_with_single_entry_neighbor() -> anyhow::Result<()> {
    // Only one depth-0 neighbor (`hub`), followed by 16 depth-1 neighbors and 16 depth-2 neighbors
    // (256 distinct 3-hop paths). Shuffling only `me`'s neighbors would be completely deterministic.
    let mut edges = vec![("me".to_string(), "hub".to_string())];
    for b in 0..16 {
        let b_name = format!("b{b}");
        edges.push(("hub".to_string(), b_name.clone()));
        for c in 0..16 {
            edges.push((b_name.clone(), format!("c{c}")));
        }
    }
    for c in 0..16 {
        edges.push((format!("c{c}"), "exit".to_string()));
    }

    let net = Net::from_json(&healthy_topology(&edges))?;
    let me = net.key("me");
    let exit = net.key("exit");

    let mut seen_sets: HashSet<BTreeSet<Vec<String>>> = HashSet::new();
    let mut seen_orders: Vec<Vec<Vec<String>>> = Vec::new();

    for _ in 0..8 {
        let paths: Vec<Vec<String>> = net
            .graph
            .simple_paths(&me, &exit, 4, Some(100), forward_value_fn(3))
            .into_iter()
            .map(|(nodes, ..)| nodes.iter().map(|k| net.name(k)).collect())
            .collect();
        assert_eq!(paths.len(), 100);
        let set: BTreeSet<_> = paths.iter().cloned().collect();
        assert_eq!(set.len(), 100);
        seen_sets.insert(set);
        seen_orders.push(paths);
    }

    assert!(
        seen_sets.len() > 1,
        "depth-1+ neighbor randomization must produce different 100-path subsets even with a single first hop"
    );
    assert!(
        orders_differ_on_shared_paths(&seen_orders),
        "depth-1+ neighbor randomization must produce non-deterministic orders"
    );
    Ok(())
}

#[test]
fn bounded_loopback_search_should_yield_different_subsets_and_non_deterministic_orders() -> anyhow::Result<()> {
    // Small clique: 5 relays -> 5 * 4 = 20 distinct 2-hop loops (<= 100).
    let build_clique = |n: usize| -> anyhow::Result<Net> {
        let mut edges = Vec::new();
        for i in 0..n {
            let ri = format!("r{i}");
            edges.push(("me".to_string(), ri.clone()));
            edges.push((ri.clone(), "me".to_string()));
            for j in 0..n {
                if i != j {
                    edges.push((ri.clone(), format!("r{j}")));
                }
            }
        }
        Net::from_json(&healthy_topology(&edges))
    };

    let small = build_clique(5)?;
    let mut small_canonical: Option<BTreeSet<Vec<String>>> = None;
    let mut small_orders: HashSet<Vec<Vec<String>>> = HashSet::new();
    for _ in 0..10 {
        let loops: Vec<Vec<String>> = small
            .graph
            .simple_loopback_to_self(2, Some(100))
            .into_iter()
            .map(|(nodes, _)| nodes.iter().map(|k| small.name(k)).collect())
            .collect();
        assert_eq!(loops.len(), 20);
        let set: BTreeSet<_> = loops.iter().cloned().collect();
        assert_eq!(set.len(), 20);
        if let Some(expected) = &small_canonical {
            assert_eq!(&set, expected, "small loopback graph must return the same loop set");
        } else {
            small_canonical = Some(set);
        }
        small_orders.insert(loops);
    }
    assert!(
        small_orders.len() > 1,
        "small loopback graph must return loops in non-deterministic order"
    );

    // High-variability clique: 15 relays -> 15 * 14 = 210 distinct 2-hop loops (> 100).
    let large = build_clique(15)?;
    let mut large_sets: HashSet<BTreeSet<Vec<String>>> = HashSet::new();
    let mut large_orders: Vec<Vec<Vec<String>>> = Vec::new();
    for _ in 0..8 {
        let loops: Vec<Vec<String>> = large
            .graph
            .simple_loopback_to_self(2, Some(100))
            .into_iter()
            .map(|(nodes, _)| nodes.iter().map(|k| large.name(k)).collect())
            .collect();
        assert_eq!(loops.len(), 100);
        let set: BTreeSet<_> = loops.iter().cloned().collect();
        assert_eq!(set.len(), 100);
        large_sets.insert(set);
        large_orders.push(loops);
    }
    assert!(
        large_sets.len() > 1,
        "high-variability simple_loopback_to_self(take_count=100) must yield different subsets across calls"
    );
    assert!(
        orders_differ_on_shared_paths(&large_orders),
        "high-variability simple_loopback_to_self(take_count=100) must vary loop order across calls"
    );
    Ok(())
}

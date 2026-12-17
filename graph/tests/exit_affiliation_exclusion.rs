//! Acceptance tests for config-driven exit-affiliation and pairwise relay exclusion (issue #161).

mod common;

use std::{
    collections::HashSet,
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use common::Net;
use hopr_api::{
    Address,
    graph::{NetworkGraphTraverse, NetworkGraphWrite, function::EdgeValueFn},
    types::primitive::prelude::BytesRepresentable,
};
use hopr_network_graph::{
    AffiliationConfig, DEFAULT_EDGE_PENALTY, DEFAULT_MIN_ACK_RATE, NodeAffiliation, NodeAffiliationStore,
    correlation::{SearchContext, next_selection_id, with_search_context},
};

fn addr(byte: u8) -> Address {
    Address::from([byte; Address::SIZE])
}

/// Exclusion is off by default, so every exclusion test opts in explicitly.
fn enabled() -> AffiliationConfig {
    AffiliationConfig {
        enabled: true,
        ..AffiliationConfig::default()
    }
}

fn enabled_net(json: &str) -> anyhow::Result<Net> {
    Net::from_json_with_affiliation(json, enabled())
}

const DIAMOND_JSON: &str = r#"{
          "me": "me",
          "ticket_face_value": 100,
          "edges": [
            { "from": "me",    "to": "r_aff", "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 },
            { "from": "r_aff", "to": "exit",  "balance": 100000, "relayed_ms": 20 },
            { "from": "me",    "to": "r_ind", "connected": true, "latency_ms": 25, "balance": 100000, "relayed_ms": 30 },
            { "from": "r_ind", "to": "exit",  "balance": 100000, "relayed_ms": 30 },
            { "from": "exit",  "to": "r_aff", "balance": 100000, "relayed_ms": 20 },
            { "from": "r_aff", "to": "me",    "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 },
            { "from": "exit",  "to": "r_ind", "balance": 100000, "relayed_ms": 30 },
            { "from": "r_ind", "to": "me",    "connected": true, "latency_ms": 25, "balance": 100000, "relayed_ms": 30 }
          ]
        }"#;

/// Diamond topology with two parallel 1-hop relays (`r_aff` and `r_ind`) for both forward and
/// return directions.
fn diamond_1hop() -> anyhow::Result<Net> {
    enabled_net(DIAMOND_JSON)
}

#[test]
fn affiliation_config_should_default_to_disabled() {
    assert!(!AffiliationConfig::default().enabled);
}

#[test]
fn forward_and_return_1hop_should_not_exclude_affiliated_relay_by_default_but_should_when_enabled() -> anyhow::Result<()>
{
    let affiliate = |net: &Net| {
        net.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(1)));
        net.set_affiliation("r_aff", NodeAffiliation::default().with_safe(addr(1)));
        net.set_affiliation("r_ind", NodeAffiliation::default().with_safe(addr(2)));
    };

    // Default config: pre-feature behaviour, the affiliated relay is still returned in both directions.
    let default_net = Net::from_json(DIAMOND_JSON)?;
    affiliate(&default_net);
    let expected = vec![vec!["r_aff"], vec!["r_ind"]];
    assert_eq!(default_net.forward("exit", 1).names(), expected);
    assert_eq!(default_net.returning("exit", 1).names(), expected);

    // Hard exclusion opted in on the same fixture drops the affiliated relay.
    let hard_net = Net::from_json_with_affiliation(
        DIAMOND_JSON,
        AffiliationConfig {
            fallback_when_exhausted: false,
            ..enabled()
        },
    )?;
    affiliate(&hard_net);
    assert_eq!(hard_net.forward("exit", 1).names(), vec![vec!["r_ind"]]);
    assert_eq!(hard_net.returning("exit", 1).names(), vec![vec!["r_ind"]]);
    Ok(())
}

#[test]
fn forward_and_return_1hop_should_exclude_relay_sharing_safe_with_exit() -> anyhow::Result<()> {
    let net = diamond_1hop()?;
    net.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(1)));
    net.set_affiliation("r_aff", NodeAffiliation::default().with_safe(addr(1)));
    net.set_affiliation("r_ind", NodeAffiliation::default().with_safe(addr(2)));

    assert_eq!(net.forward("exit", 1).names(), vec![vec!["r_ind"]]);
    assert_eq!(net.returning("exit", 1).names(), vec![vec!["r_ind"]]);
    Ok(())
}

#[test]
fn forward_and_return_1hop_should_exclude_relay_sharing_safe_owner_with_exit() -> anyhow::Result<()> {
    let net = diamond_1hop()?;
    // Distinct Safes, overlapping multi-sig owner `addr(99)`.
    net.set_affiliation(
        "exit",
        NodeAffiliation::default()
            .with_safe(addr(1))
            .with_safe_owners([addr(10), addr(99)]),
    );
    net.set_affiliation(
        "r_aff",
        NodeAffiliation::default()
            .with_safe(addr(2))
            .with_safe_owners([addr(99), addr(20)]),
    );
    net.set_affiliation(
        "r_ind",
        NodeAffiliation::default()
            .with_safe(addr(3))
            .with_safe_owners([addr(30)]),
    );

    assert_eq!(net.forward("exit", 1).names(), vec![vec!["r_ind"]]);
    assert_eq!(net.returning("exit", 1).names(), vec![vec!["r_ind"]]);
    Ok(())
}

#[test]
fn forward_and_return_1hop_should_exclude_relay_sharing_ipv4_slash16_or_ipv6_slash32_with_exit() -> anyhow::Result<()> {
    let net = diamond_1hop()?;
    net.set_affiliation(
        "exit",
        NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(45, 77, 10, 1)]),
    );
    net.set_affiliation(
        "r_aff",
        NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(45, 77, 250, 9)]),
    );
    net.set_affiliation(
        "r_ind",
        NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(45, 78, 10, 1)]),
    );

    assert_eq!(net.forward("exit", 1).names(), vec![vec!["r_ind"]]);
    assert_eq!(net.returning("exit", 1).names(), vec![vec!["r_ind"]]);

    // IPv6 /32 matching on the same topology.
    net.set_affiliation(
        "exit",
        NodeAffiliation::default().with_ipv6_addrs(["2a01:4f8:100::1".parse::<Ipv6Addr>()?]),
    );
    net.set_affiliation(
        "r_aff",
        NodeAffiliation::default().with_ipv6_addrs(["2a01:4f8:999::2".parse::<Ipv6Addr>()?]),
    );
    net.set_affiliation(
        "r_ind",
        NodeAffiliation::default().with_ipv6_addrs(["2a01:4f9:100::1".parse::<Ipv6Addr>()?]),
    );

    assert_eq!(net.forward("exit", 1).names(), vec![vec!["r_ind"]]);
    assert_eq!(net.returning("exit", 1).names(), vec![vec!["r_ind"]]);
    Ok(())
}

#[test]
fn multi_hop_forward_and_return_should_exclude_exit_affiliated_relays_at_every_position() -> anyhow::Result<()> {
    // Two 3-hop chains for forward and return:
    //   bad_chain:  r1 -> r2_aff -> r3  (middle relay r2_aff shares /16 with exit)
    //   good_chain: g1 -> g2 -> g3      (all mutually independent and independent from exit)
    let net = enabled_net(
        r#"{
          "me": "me",
          "ticket_face_value": 100,
          "edges": [
            { "from": "me",     "to": "r1",     "connected": true, "latency_ms": 10, "balance": 100000, "relayed_ms": 20 },
            { "from": "r1",     "to": "r2_aff", "balance": 100000, "relayed_ms": 20 },
            { "from": "r2_aff", "to": "r3",     "balance": 100000, "relayed_ms": 20 },
            { "from": "r3",     "to": "exit",   "balance": 100000, "relayed_ms": 20 },
            { "from": "me",     "to": "g1",     "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 25 },
            { "from": "g1",     "to": "g2",     "balance": 100000, "relayed_ms": 25 },
            { "from": "g2",     "to": "g3",     "balance": 100000, "relayed_ms": 25 },
            { "from": "g3",     "to": "exit",   "balance": 100000, "relayed_ms": 25 },

            { "from": "exit",   "to": "r3",     "balance": 100000, "relayed_ms": 20 },
            { "from": "r3",     "to": "r2_aff", "balance": 100000, "relayed_ms": 20 },
            { "from": "r2_aff", "to": "r1",     "balance": 100000, "relayed_ms": 20 },
            { "from": "r1",     "to": "me",     "connected": true, "latency_ms": 10, "balance": 100000, "relayed_ms": 20 },
            { "from": "exit",   "to": "g3",     "balance": 100000, "relayed_ms": 25 },
            { "from": "g3",     "to": "g2",     "balance": 100000, "relayed_ms": 25 },
            { "from": "g2",     "to": "g1",     "balance": 100000, "relayed_ms": 25 },
            { "from": "g1",     "to": "me",     "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 25 }
          ]
        }"#,
    )?;

    net.set_affiliation(
        "exit",
        NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(88, 10, 1, 1)]),
    );
    net.set_affiliation(
        "r2_aff",
        NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(88, 10, 50, 9)]),
    );

    assert_eq!(net.forward("exit", 3).names(), vec![vec!["g1", "g2", "g3"]]);
    assert_eq!(net.returning("exit", 3).names(), vec![vec!["g3", "g2", "g1"]]);

    // Split `compute_paths_spread` pattern on return paths inside SearchContext::with_exit(exit):
    // Step 2 calls `simple_paths(&r3, &me, 3)` where source is `r3`, NOT `exit`.
    // Scoped search must stay strict (not fall back per sub-query) and exclude `r2_aff`.
    let value_fn = EdgeValueFn::returning(
        std::num::NonZeroUsize::new(3).expect("non-zero"),
        DEFAULT_EDGE_PENALTY,
        DEFAULT_MIN_ACK_RATE,
        Some(100u64.into()),
    );
    let ctx = SearchContext::new(next_selection_id(), "return").with_exit(net.key("exit"));
    let via_r3 = with_search_context(ctx, || {
        net.graph
            .simple_paths(&net.key("r3"), &net.key("me"), 3, None, value_fn)
    });
    assert!(
        via_r3.is_empty(),
        "scoped split return search starting at r3 must exclude r2_aff affiliated with exit and not fall back per \
         sub-query"
    );

    Ok(())
}

#[test]
fn pairwise_relay_distinctness_should_exclude_relays_affiliated_with_earlier_hops_when_enabled() -> anyhow::Result<()> {
    // 2-hop topology:
    //   me -> r1 -> r2_same_op -> exit   (r1 and r2_same_op share a Safe, neither shares with exit)
    //   me -> r1 -> r2_other   -> exit   (all distinct)
    let json = r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "me",         "to": "r1",         "connected": true, "latency_ms": 10, "balance": 100000, "relayed_ms": 20 },
        { "from": "r1",         "to": "r2_same_op", "balance": 100000, "relayed_ms": 20 },
        { "from": "r2_same_op", "to": "exit",       "balance": 100000, "relayed_ms": 20 },
        { "from": "r1",         "to": "r2_other",   "balance": 100000, "relayed_ms": 25 },
        { "from": "r2_other",   "to": "exit",       "balance": 100000, "relayed_ms": 25 }
      ]
    }"#;

    // Default (`enforce_distinct_relays = true`, Tor-style): rejects r1 -> r2_same_op.
    let net_pairwise = enabled_net(json)?;
    net_pairwise.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(1)));
    net_pairwise.set_affiliation("r1", NodeAffiliation::default().with_safe(addr(2)));
    net_pairwise.set_affiliation("r2_same_op", NodeAffiliation::default().with_safe(addr(2)));
    net_pairwise.set_affiliation("r2_other", NodeAffiliation::default().with_safe(addr(3)));

    assert_eq!(net_pairwise.forward("exit", 2).names(), vec![vec!["r1", "r2_other"]]);

    // With `enforce_distinct_relays = false` (exit-only): allows both paths since neither relay
    // shares affiliation with `exit`.
    let exit_only_cfg = AffiliationConfig {
        enforce_distinct_relays: false,
        ..enabled()
    };
    let net_exit_only = Net::from_json_with_affiliation(json, exit_only_cfg)?;
    net_exit_only.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(1)));
    net_exit_only.set_affiliation("r1", NodeAffiliation::default().with_safe(addr(2)));
    net_exit_only.set_affiliation("r2_same_op", NodeAffiliation::default().with_safe(addr(2)));
    net_exit_only.set_affiliation("r2_other", NodeAffiliation::default().with_safe(addr(3)));

    assert_eq!(
        net_exit_only.forward("exit", 2).names(),
        vec![vec!["r1", "r2_other"], vec!["r1", "r2_same_op"]]
    );
    Ok(())
}

#[test]
fn extended_forward_phase2_should_exclude_exit_and_exit_affiliated_relays() -> anyhow::Result<()> {
    // Exit has no incoming channels (Phase 2 appends exit after finding relay prefixes from me).
    let net = enabled_net(
        r#"{
          "me": "me",
          "nodes": ["exit"],
          "ticket_face_value": 100,
          "edges": [
            { "from": "me", "to": "r_aff", "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 },
            { "from": "me", "to": "r_ind", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 25 },
            { "from": "me", "to": "exit",  "connected": true, "latency_ms": 10, "balance": 100000, "relayed_ms": 10 }
          ]
        }"#,
    )?;
    net.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(7)));
    net.set_affiliation("r_aff", NodeAffiliation::default().with_safe(addr(7)));
    net.set_affiliation("r_ind", NodeAffiliation::default().with_safe(addr(8)));

    assert_eq!(
        net.extended_forward("exit", 1).names(),
        vec![vec!["r_ind"]],
        "Phase-2 prefix search must exclude both exit itself and exit-affiliated r_aff"
    );
    Ok(())
}

#[test]
fn endpoints_me_and_exit_should_never_be_excluded_even_when_affiliated() -> anyhow::Result<()> {
    let net = enabled_net(
        r#"{
          "me": "me",
          "ticket_face_value": 100,
          "edges": [
            { "from": "me",   "to": "exit", "connected": true, "latency_ms": 10, "balance": 100000 },
            { "from": "me",   "to": "r1",   "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 },
            { "from": "r1",   "to": "exit", "balance": 100000, "relayed_ms": 20 },
            { "from": "exit", "to": "r1",   "balance": 100000, "relayed_ms": 20 },
            { "from": "r1",   "to": "me",   "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 }
          ]
        }"#,
    )?;

    // `me` shares Safe and /16 with `exit`, and `me` also shares a Safe owner with `r1`.
    // Neither `me` nor `exit` as path endpoints should be blocked, and `me`'s own metadata must
    // not block `r1`.
    net.set_affiliation(
        "me",
        NodeAffiliation::default()
            .with_safe(addr(1))
            .with_safe_owners([addr(50)])
            .with_ipv4_addrs([Ipv4Addr::new(91, 20, 1, 1)]),
    );
    net.set_affiliation(
        "exit",
        NodeAffiliation::default()
            .with_safe(addr(1))
            .with_ipv4_addrs([Ipv4Addr::new(91, 20, 2, 2)]),
    );
    net.set_affiliation(
        "r1",
        NodeAffiliation::default()
            .with_safe(addr(9))
            .with_safe_owners([addr(50)]),
    );

    // 0-hop direct path succeeds (empty intermediate list).
    assert_eq!(net.forward("exit", 0).names(), vec![Vec::<String>::new()]);
    // 1-hop forward and return paths through r1 succeed.
    assert_eq!(net.forward("exit", 1).names(), vec![vec!["r1"]]);
    assert_eq!(net.returning("exit", 1).names(), vec![vec!["r1"]]);
    Ok(())
}

#[test]
fn exhaustion_should_respect_hard_vs_soft_fallback_and_scoped_relaxation() -> anyhow::Result<()> {
    let json = r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "me",   "to": "r1",   "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 },
        { "from": "r1",   "to": "exit", "balance": 100000, "relayed_ms": 20 }
      ]
    }"#;

    // Hard exclusion (`fallback_when_exhausted = false`): returns empty when sole relay is affiliated.
    let hard_cfg = AffiliationConfig {
        fallback_when_exhausted: false,
        ..enabled()
    };
    let net_hard = Net::from_json_with_affiliation(json, hard_cfg)?;
    net_hard.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(42)));
    net_hard.set_affiliation("r1", NodeAffiliation::default().with_safe(addr(42)));
    assert!(net_hard.forward("exit", 1).is_empty());

    // Soft fallback (`fallback_when_exhausted = true`, default):
    // - Direct call falls back to unconstrained `r1` when all relays are affiliated.
    // - Scoped call (`SearchContext::with_exit`) stays strict so a caller can decide at whole-query level.
    // - Scoped relaxed call (`with_relaxed_affiliation`) returns `r1`.
    let net_soft = enabled_net(json)?;
    net_soft.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(42)));
    net_soft.set_affiliation("r1", NodeAffiliation::default().with_safe(addr(42)));

    assert_eq!(net_soft.forward("exit", 1).names(), vec![vec!["r1"]]);

    let make_vf = || {
        EdgeValueFn::forward(
            std::num::NonZeroUsize::new(2).expect("non-zero"),
            DEFAULT_EDGE_PENALTY,
            DEFAULT_MIN_ACK_RATE,
            Some(100u64.into()),
        )
    };
    let strict_ctx = SearchContext::new(next_selection_id(), "forward").with_exit(net_soft.key("exit"));
    let strict = with_search_context(strict_ctx, || {
        net_soft
            .graph
            .simple_paths(&net_soft.key("me"), &net_soft.key("exit"), 2, None, make_vf())
    });
    assert!(
        strict.is_empty(),
        "scoped search must stay strict so caller controls whole-query fallback"
    );

    let relaxed_ctx = strict_ctx.with_relaxed_affiliation();
    let relaxed = with_search_context(relaxed_ctx, || {
        net_soft
            .graph
            .simple_paths(&net_soft.key("me"), &net_soft.key("exit"), 2, None, make_vf())
    });
    assert_eq!(relaxed.len(), 1);
    Ok(())
}

#[test]
fn affiliation_updates_node_removal_loopback_and_arc_delegation_should_be_consistent() -> anyhow::Result<()> {
    let hard_cfg = AffiliationConfig {
        fallback_when_exhausted: false,
        ..enabled()
    };
    let net = Net::from_json_with_affiliation(
        r#"{
          "me": "me",
          "ticket_face_value": 100,
          "edges": [
            { "from": "me",   "to": "r1",   "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 },
            { "from": "r1",   "to": "r2",   "balance": 100000, "relayed_ms": 20 },
            { "from": "r2",   "to": "me",   "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 },
            { "from": "r1",   "to": "exit", "balance": 100000, "relayed_ms": 20 }
          ]
        }"#,
        hard_cfg,
    )?;

    let shared = Arc::new(net.graph.clone());
    shared.set_node_affiliation(&net.key("exit"), NodeAffiliation::default().with_safe(addr(42)));
    shared.set_node_affiliation(&net.key("r1"), NodeAffiliation::default().with_safe(addr(42)));

    assert!(net.forward("exit", 1).is_empty());
    assert!(shared.is_affiliated_with(&net.key("r1"), &net.key("exit")));
    assert_eq!(
        shared.affiliated_nodes(&net.key("exit")),
        HashSet::from([net.key("r1")])
    );

    // Loopback probing is NOT restricted by exit affiliation.
    assert_eq!(net.loopback(2), vec![vec!["r1", "r2", "me"]]);

    // Clearing r1's affiliation immediately re-admits it.
    shared.clear_node_affiliation(&net.key("r1"));
    assert_eq!(net.forward("exit", 1).names(), vec![vec!["r1"]]);

    // Re-affiliating then removing and re-adding r1 must not leak stale affiliation.
    shared.set_node_affiliation(&net.key("r1"), NodeAffiliation::default().with_safe(addr(42)));
    assert!(shared.node_affiliation(&net.key("r1")).is_some());
    shared.remove_node(&net.key("r1"));
    shared.add_node(net.key("r1"));
    assert!(shared.node_affiliation(&net.key("r1")).is_none());
    assert!(!shared.is_affiliated_with(&net.key("r1"), &net.key("exit")));
    Ok(())
}

#[test]
fn affiliation_exclusion_can_be_disabled_via_config() -> anyhow::Result<()> {
    let disabled = AffiliationConfig {
        enabled: false,
        fallback_when_exhausted: false,
        ..enabled()
    };
    let net = Net::from_json_with_affiliation(
        r#"{
          "me": "me",
          "ticket_face_value": 100,
          "edges": [
            { "from": "me",   "to": "r_aff", "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 },
            { "from": "r_aff", "to": "exit", "balance": 100000, "relayed_ms": 20 }
          ]
        }"#,
        disabled,
    )?;
    net.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(5)));
    net.set_affiliation("r_aff", NodeAffiliation::default().with_safe(addr(5)));

    assert_eq!(net.forward("exit", 1).names(), vec![vec!["r_aff"]]);
    Ok(())
}

#[test]
fn relaxed_phase2_prefix_search_should_still_exclude_scoped_exit_from_relay_slots() -> anyhow::Result<()> {
    let net = enabled_net(
        r#"{
          "me": "me",
          "ticket_face_value": 100,
          "edges": [
            { "from": "me", "to": "exit",  "connected": true, "latency_ms": 5,  "balance": 100000, "relayed_ms": 5 },
            { "from": "me", "to": "r_aff", "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 }
          ]
        }"#,
    )?;
    net.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(7)));
    net.set_affiliation("r_aff", NodeAffiliation::default().with_safe(addr(7)));

    let value_fn = EdgeValueFn::forward_without_self_loopback(
        std::num::NonZeroUsize::new(2).expect("non-zero"),
        DEFAULT_EDGE_PENALTY,
        DEFAULT_MIN_ACK_RATE,
        Some(100u64.into()),
    );
    let ctx = SearchContext::new(next_selection_id(), "phase2")
        .with_exit(net.key("exit"))
        .with_relaxed_affiliation();
    let found = with_search_context(ctx, || net.graph.simple_paths_from(&net.key("me"), 1, None, value_fn));
    let names: Vec<Vec<String>> = found
        .into_iter()
        .map(|(p, ..)| p.iter().map(|k| net.name(k)).collect())
        .collect();
    assert_eq!(
        names,
        vec![vec!["r_aff".to_string()]],
        "the scoped exit must not occupy a relay slot even when affiliation checks are relaxed"
    );
    Ok(())
}

fn scoped_continuation_net(affiliation: AffiliationConfig) -> anyhow::Result<Net> {
    let net = Net::from_json_with_affiliation(
        r#"{
          "me": "me",
          "ticket_face_value": 100,
          "edges": [
            { "from": "relay", "to": "me", "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 }
          ],
          "nodes": ["exit"]
        }"#,
        affiliation,
    )?;
    net.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(7)));
    net.set_affiliation("relay", NodeAffiliation::default().with_safe(addr(7)));
    Ok(net)
}

fn scoped_continuation_len(net: &Net, ctx: SearchContext) -> usize {
    let value_fn = EdgeValueFn::returning(
        std::num::NonZeroUsize::new(1).expect("non-zero"),
        DEFAULT_EDGE_PENALTY,
        DEFAULT_MIN_ACK_RATE,
        Some(100u64.into()),
    );
    with_search_context(ctx, || {
        net.graph
            .simple_paths(&net.key("relay"), &net.key("me"), 1, None, value_fn)
    })
    .len()
}

#[test]
fn scoped_continuation_should_recheck_first_relay_affiliation_with_exit_under_hard_exclusion() -> anyhow::Result<()> {
    let hard = AffiliationConfig {
        fallback_when_exhausted: false,
        ..enabled()
    };
    let net = scoped_continuation_net(hard)?;
    let scoped = || SearchContext::new(next_selection_id(), "return").with_exit(net.key("exit"));

    assert_eq!(
        scoped_continuation_len(&net, scoped()),
        0,
        "a first relay that now shares the exit's Safe must yield no continuation"
    );
    assert_eq!(
        scoped_continuation_len(&net, scoped().with_relaxed_affiliation()),
        1,
        "relaxed search keeps the continuation"
    );

    let disabled = AffiliationConfig { enabled: false, ..hard };
    let net = scoped_continuation_net(disabled)?;
    assert_eq!(
        scoped_continuation_len(
            &net,
            SearchContext::new(next_selection_id(), "return").with_exit(net.key("exit"))
        ),
        1,
        "disabled affiliation keeps the continuation"
    );

    // Unaffiliated first relay is unaffected.
    let net = scoped_continuation_net(hard)?;
    net.set_affiliation("relay", NodeAffiliation::default().with_safe(addr(8)));
    assert_eq!(
        scoped_continuation_len(
            &net,
            SearchContext::new(next_selection_id(), "return").with_exit(net.key("exit"))
        ),
        1
    );
    Ok(())
}

#[test]
fn scoped_exit_should_stay_out_of_relay_slots_when_affiliation_is_disabled() -> anyhow::Result<()> {
    let cfg = AffiliationConfig {
        enabled: false,
        ..enabled()
    };
    let net = Net::from_json_with_affiliation(
        r#"{
          "me": "me",
          "ticket_face_value": 100,
          "edges": [
            { "from": "me", "to": "exit",  "connected": true, "latency_ms": 5,  "balance": 100000, "relayed_ms": 5 },
            { "from": "me", "to": "relay", "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 },
            { "from": "exit",  "to": "dest", "balance": 100000, "relayed_ms": 5 },
            { "from": "relay", "to": "dest", "balance": 100000, "relayed_ms": 20 }
          ]
        }"#,
        cfg,
    )?;
    let ctx = || SearchContext::new(next_selection_id(), "phase2").with_exit(net.key("exit"));
    let vf = |n: usize| {
        EdgeValueFn::forward_without_self_loopback(
            std::num::NonZeroUsize::new(n).expect("non-zero"),
            DEFAULT_EDGE_PENALTY,
            DEFAULT_MIN_ACK_RATE,
            Some(100u64.into()),
        )
    };
    let names = |found: Vec<(Vec<hopr_api::OffchainPublicKey>, _, _)>| -> Vec<Vec<String>> {
        found
            .into_iter()
            .map(|(p, ..)| p.iter().map(|k| net.name(k)).collect())
            .collect()
    };

    let from = with_search_context(ctx(), || net.graph.simple_paths_from(&net.key("me"), 1, None, vf(2)));
    assert_eq!(names(from), vec![vec!["relay".to_string()]]);

    let to = with_search_context(ctx(), || {
        net.graph.simple_paths(&net.key("me"), &net.key("dest"), 2, None, vf(2))
    });
    assert_eq!(names(to), vec![vec!["relay".to_string()]]);
    Ok(())
}

fn scoped_prefix_from_relay_len(net: &Net, ctx: SearchContext) -> usize {
    let value_fn = EdgeValueFn::forward_without_self_loopback(
        std::num::NonZeroUsize::new(2).expect("non-zero"),
        DEFAULT_EDGE_PENALTY,
        DEFAULT_MIN_ACK_RATE,
        Some(100u64.into()),
    );
    with_search_context(ctx, || {
        net.graph.simple_paths_from(&net.key("relay"), 1, None, value_fn)
    })
    .len()
}

#[test]
fn scoped_prefix_search_should_agree_with_point_to_point_on_first_relay_affiliation() -> anyhow::Result<()> {
    let hard = AffiliationConfig {
        fallback_when_exhausted: false,
        ..enabled()
    };
    let net = scoped_continuation_net(hard)?;
    let scoped = || SearchContext::new(next_selection_id(), "phase2").with_exit(net.key("exit"));

    assert_eq!(scoped_continuation_len(&net, scoped()), 0);
    assert_eq!(scoped_prefix_from_relay_len(&net, scoped()), 0);
    assert_eq!(
        scoped_prefix_from_relay_len(&net, scoped().with_relaxed_affiliation()),
        1
    );
    Ok(())
}

#[test]
fn scoped_fixed_destination_relay_should_be_checked_against_exit_under_hard_exclusion() -> anyhow::Result<()> {
    let net = diamond_1hop()?;
    net.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(5)));
    net.set_affiliation("r_aff", NodeAffiliation::default().with_safe(addr(5)));
    let scoped = || SearchContext::new(next_selection_id(), "phase1").with_exit(net.key("exit"));
    let one_edge = |ctx: SearchContext, dest: &str| {
        let value_fn = EdgeValueFn::forward_without_self_loopback(
            std::num::NonZeroUsize::new(1).expect("non-zero"),
            DEFAULT_EDGE_PENALTY,
            DEFAULT_MIN_ACK_RATE,
            Some(100u64.into()),
        );
        with_search_context(ctx, || {
            net.graph
                .simple_paths(&net.key("me"), &net.key(dest), 1, None, value_fn)
        })
        .len()
    };

    // The destination is a relay of the complete route, so it must not share a Safe with the exit.
    assert_eq!(one_edge(scoped(), "r_aff"), 0);
    assert_eq!(one_edge(scoped(), "r_ind"), 1);
    assert_eq!(one_edge(scoped().with_relaxed_affiliation(), "r_aff"), 1);
    Ok(())
}

#[test]
fn scoped_strict_search_should_not_fall_back_or_surface_exit_as_relay() -> anyhow::Result<()> {
    // Default config has `fallback_when_exhausted = true`; a scoped search must still stay empty.
    let net = scoped_continuation_net(enabled())?;
    let scoped = || SearchContext::new(next_selection_id(), "return").with_exit(net.key("exit"));

    assert_eq!(scoped_continuation_len(&net, scoped()), 0);
    assert_eq!(scoped_prefix_from_relay_len(&net, scoped()), 0);
    Ok(())
}

#[test]
fn scoped_fixed_destination_relay_should_stay_distinct_from_earlier_relays() -> anyhow::Result<()> {
    // me -> a -> b, where `b` is the fixed destination but a relay of the full route toward `exit`.
    let net = enabled_net(
        r#"{
          "me": "me",
          "ticket_face_value": 100,
          "edges": [
            { "from": "me", "to": "a", "connected": true, "latency_ms": 15, "balance": 100000, "relayed_ms": 20 },
            { "from": "a",  "to": "b", "balance": 100000, "relayed_ms": 20 }
          ],
          "nodes": ["exit"]
        }"#,
    )?;
    net.set_affiliation("a", NodeAffiliation::default().with_safe(addr(3)));
    net.set_affiliation("b", NodeAffiliation::default().with_safe(addr(3)));
    net.set_affiliation("exit", NodeAffiliation::default().with_safe(addr(4)));
    let scoped = || SearchContext::new(next_selection_id(), "phase1").with_exit(net.key("exit"));
    let two_edges = |ctx: SearchContext| {
        let value_fn = EdgeValueFn::forward_without_self_loopback(
            std::num::NonZeroUsize::new(2).expect("non-zero"),
            DEFAULT_EDGE_PENALTY,
            DEFAULT_MIN_ACK_RATE,
            Some(100u64.into()),
        );
        with_search_context(ctx, || {
            net.graph.simple_paths(&net.key("me"), &net.key("b"), 2, None, value_fn)
        })
        .len()
    };

    assert_eq!(two_edges(scoped()), 0);
    assert_eq!(two_edges(scoped().with_relaxed_affiliation()), 1);
    Ok(())
}

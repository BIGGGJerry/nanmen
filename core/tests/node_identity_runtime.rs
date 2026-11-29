use nanmen_core::config::{Config, Node, ProxyGroup};
use nanmen_core::strategy::{HealthRegistry, StrategySet, Transport};

fn selected(strategy: &StrategySet, group: &str) -> String {
    strategy
        .resolve_group(group, Transport::Tcp, &HealthRegistry::new())
        .unwrap()
        .node
}

fn node(id: &str, name: &str) -> Node {
    Node {
        node_id: id.into(),
        name: name.into(),
        kind: "socks5".into(),
        server: "127.0.0.1".into(),
        port: 1080,
        ..Node::default()
    }
}

#[test]
fn group_selection_resolves_permanent_node_id() {
    let mut cfg = Config::default();
    cfg.nodes = vec![node("id-a", "A"), node("id-b", "B")];
    cfg.proxy_groups = vec![ProxyGroup {
        name: "Streaming".into(),
        kind: "select".into(),
        members: vec!["A".into(), "B".into()],
        ..ProxyGroup::default()
    }];
    cfg.group_selections
        .insert("Streaming".into(), "id-b".into());
    let strategy = StrategySet::from_config(&cfg);
    assert_eq!(selected(&strategy, "Streaming"), "B");
    let switched = strategy
        .with_node_selection("Streaming", "id-a")
        .expect("select by id");
    assert_eq!(selected(&switched, "Streaming"), "A");
}

#[test]
fn legacy_name_selection_still_works() {
    let mut cfg = Config::default();
    cfg.nodes = vec![node("", "Legacy")];
    cfg.proxy_groups = vec![ProxyGroup {
        name: "G".into(),
        kind: "select".into(),
        members: vec!["Legacy".into()],
        ..ProxyGroup::default()
    }];
    cfg.group_selections.insert("G".into(), "Legacy".into());
    let strategy = StrategySet::from_config(&cfg);
    assert_eq!(selected(&strategy, "G"), "Legacy");
}

#[test]
fn missing_group_selection_blocks_instead_of_direct() {
    let mut cfg = Config::default();
    cfg.nodes = vec![node("id-a", "A")];
    cfg.proxy_groups = vec![ProxyGroup {
        name: "G".into(),
        kind: "select".into(),
        members: vec!["Removed".into()],
        ..ProxyGroup::default()
    }];
    cfg.group_selections
        .insert("G".into(), "deleted-node-id".into());
    let strategy = StrategySet::from_config(&cfg);
    assert!(strategy
        .resolve_group("G", Transport::Tcp, &HealthRegistry::new())
        .is_err());
}

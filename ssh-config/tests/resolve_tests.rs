//! Resolution-engine tests: inheritance, variable substitution, overrides, gateways.

use persona_ssh_config::{resolve, FieldValue, MachineSource, SshConfigSource};

fn src(s: &str) -> SshConfigSource {
    SshConfigSource::from_str(s).expect("source should parse")
}
fn mach(s: &str) -> MachineSource {
    MachineSource::from_str(s).expect("machine should parse")
}
fn empty_mach() -> MachineSource {
    MachineSource::default()
}

fn scalar(host: &persona_ssh_config::ResolvedHost, key: &str) -> String {
    match host.fields.get(key) {
        Some(FieldValue::Scalar(s)) => s.clone(),
        other => panic!("expected scalar '{}', got {:?}", key, other),
    }
}
fn list(host: &persona_ssh_config::ResolvedHost, key: &str) -> Vec<String> {
    match host.fields.get(key) {
        Some(FieldValue::List(v)) => v.clone(),
        other => panic!("expected list '{}', got {:?}", key, other),
    }
}
fn host<'c>(cfg: &'c persona_ssh_config::ResolvedConfig, name: &str) -> &'c persona_ssh_config::ResolvedHost {
    cfg.hosts
        .iter()
        .find(|h| h.names.contains(&name.to_string()))
        .unwrap_or_else(|| panic!("host '{}' not found", name))
}

#[test]
fn defaults_propagate_and_host_wins_over_template() {
    let s = src(
        r#"
[defaults]
ServerAliveInterval = 120
IdentitiesOnly = true

[[templates]]
name = "linux-box"
User = "root"
Port = 22

[[hosts]]
name = "dev"
HostName = "203.0.113.10"
User = "test-user"
inherits = ["linux-box"]
"#,
    );
    let cfg = resolve(&s, &empty_mach()).unwrap();

    // globals
    assert_eq!(cfg.globals.get("ServerAliveInterval"), Some(&FieldValue::Scalar("120".into())));
    assert_eq!(cfg.globals.get("IdentitiesOnly"), Some(&FieldValue::Scalar("yes".into())));

    let dev = host(&cfg, "dev");
    assert_eq!(scalar(dev, "User"), "test-user"); // host overrides template
    assert_eq!(scalar(dev, "Port"), "22");         // from template
    assert_eq!(scalar(dev, "HostName"), "203.0.113.10");
    assert_eq!(scalar(dev, "ServerAliveInterval"), "120"); // inherited from globals
}

#[test]
fn later_template_wins_over_earlier() {
    let s = src(
        r#"
[[templates]]
name = "t1"
User = "alice"
Port = 2222
[[templates]]
name = "t2"
User = "bob"
[[hosts]]
name = "h"
inherits = ["t1", "t2"]
"#,
    );
    let cfg = resolve(&s, &empty_mach()).unwrap();
    let h = host(&cfg, "h");
    assert_eq!(scalar(h, "User"), "bob");   // t2 (later) wins
    assert_eq!(scalar(h, "Port"), "2222");  // only t1 sets it
}

#[test]
fn identity_file_accumulates_and_dedups() {
    let s = src(
        r#"
[vars]
key_dir = "~/.ssh/keys"
[defaults]
IdentityFile = ["~/.ssh/keys/default"]
[[templates]]
name = "k"
IdentityFile = ["{{ vars.key_dir }}/id_ed25519"]
[[hosts]]
name = "h"
inherits = ["k"]
IdentityFile = ["~/.ssh/keys/default"]   # dup of globals -> should dedup
"#,
    );
    let cfg = resolve(&s, &empty_mach()).unwrap();
    let ids = list(host(&cfg, "h"), "IdentityFile");
    assert_eq!(ids, vec!["~/.ssh/keys/default".to_string(), "~/.ssh/keys/id_ed25519".to_string()]);
}

#[test]
fn hostvars_self_and_machine_var_override() {
    let s = src(
        r#"
[vars]
key_dir = "~/.ssh/keys"
[[hosts]]
name = "home-pve"
HostName = "{{ hostvars.self.ip }}"
IdentityFile = ["{{ vars.key_dir }}/id_ed25519"]
"#,
    );
    let m = mach(
        r#"
[vars]
key_dir = "/custom/keys"
[hostvars.home-pve]
ip = "192.0.2.9"
"#,
    );
    let cfg = resolve(&s, &m).unwrap();
    let h = host(&cfg, "home-pve");
    assert_eq!(scalar(h, "HostName"), "192.0.2.9");
    assert_eq!(list(h, "IdentityFile"), vec!["/custom/keys/id_ed25519".to_string()]); // machine var wins
}

#[test]
fn machine_overrides_are_highest_precedence() {
    let s = src(
        r#"
[[hosts]]
name = "dev"
Port = 22
"#,
    );
    let m = mach(
        r#"
[overrides.dev]
Port = 2222
"#,
    );
    let cfg = resolve(&s, &m).unwrap();
    assert_eq!(scalar(host(&cfg, "dev"), "Port"), "2222");
}

#[test]
fn gateways_translate_to_proxyjump() {
    let s = src(
        r#"
[[hosts]]
name = "direct-only"
gateways = ["direct"]
[[hosts]]
name = "via-jump"
gateways = ["home-jump"]
[[hosts]]
name = "direct-then-jump"
gateways = ["direct", "home-jump"]
[[hosts]]
name = "multi-hop"
gateways = ["jump1", "jump2"]
"#,
    );
    let cfg = resolve(&s, &empty_mach()).unwrap();

    assert!(host(&cfg, "direct-only").fields.get("ProxyJump").is_none());
    assert_eq!(scalar(host(&cfg, "via-jump"), "ProxyJump"), "home-jump");
    // direct wins; fallback is L3 -> no ProxyJump, but warned
    assert!(host(&cfg, "direct-then-jump").fields.get("ProxyJump").is_none());
    // multi-hop -> only first hop emitted
    assert_eq!(scalar(host(&cfg, "multi-hop"), "ProxyJump"), "jump1");

    let warned: Vec<_> = cfg
        .warnings
        .iter()
        .filter(|w| w.contains("L3"))
        .collect();
    assert_eq!(warned.len(), 2, "expected L3 warnings for fallback + multi-hop, got: {:?}", cfg.warnings);
}

#[test]
fn shipped_example_resolves_machine_specific_tunnel_host() {
    let source = SshConfigSource::from_str(include_str!("../ssh-config.example.toml")).unwrap();
    let machine = mach(
        r#"
[vars]
key_dir = "C:/Users/test/.ssh/keys"
[hostvars.home-pve]
ip = "192.0.2.26"
[hostvars.gitlab-tunneled]
tunnel_host = "gitlab-ssh.example.com"
"#,
    );
    let cfg = resolve(&source, &machine).unwrap();
    let tunnel = host(&cfg, "gitlab-tunneled");
    assert_eq!(
        scalar(tunnel, "ProxyCommand"),
        "/usr/local/bin/cloudflared access ssh --hostname gitlab-ssh.example.com"
    );
}

#[test]
fn inheritance_cycle_is_rejected() {
    let s = src(
        r#"
[[templates]]
name = "a"
inherits = ["b"]
[[templates]]
name = "b"
inherits = ["a"]
[[hosts]]
name = "h"
inherits = ["a"]
"#,
    );
    assert!(resolve(&s, &empty_mach()).is_err());
}

#[test]
fn missing_template_is_rejected() {
    let s = src(
        r#"
[[hosts]]
name = "h"
inherits = ["nope"]
"#,
    );
    let err = resolve(&s, &empty_mach()).unwrap_err().to_string();
    assert!(err.contains("nope"), "{}", err);
}

#[test]
fn undefined_variable_is_rejected() {
    let s = src(
        r#"
[[hosts]]
name = "h"
HostName = "{{ vars.missing }}"
"#,
    );
    assert!(resolve(&s, &empty_mach()).is_err());
}

#[test]
fn aliases_share_one_block() {
    let s = src(
        r#"
[[hosts]]
name = "marvin"
aliases = ["sad-robot", "bighead"]
Port = 23
"#,
    );
    let cfg = resolve(&s, &empty_mach()).unwrap();
    let h = host(&cfg, "marvin");
    assert_eq!(h.names, vec!["marvin", "sad-robot", "bighead"]);
}

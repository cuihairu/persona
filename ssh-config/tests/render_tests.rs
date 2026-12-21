//! Render + IO tests: idempotency, structure, Include management.

use persona_ssh_config::{
    ensure_include, render_config, write_snippet, MachineSource, SshConfigSource,
};
use tempfile::tempdir;

fn sample_source() -> SshConfigSource {
    SshConfigSource::from_str(
        r#"
[defaults]
ServerAliveInterval = 120
IdentitiesOnly = true
[vars]
key_dir = "~/.ssh/keys"
[[templates]]
name = "linux-box"
User = "root"
Port = 22
IdentityFile = ["{{ vars.key_dir }}/id_ed25519"]
[[hosts]]
name = "dev"
HostName = "203.0.113.10"
inherits = ["linux-box"]
[[hosts]]
name = "home-pve"
HostName = "{{ hostvars.self.ip }}"
inherits = ["linux-box"]
"#,
    )
    .expect("source should parse")
}

fn sample_machine() -> MachineSource {
    MachineSource::from_str(
        r#"
[hostvars.home-pve]
ip = "192.0.2.9"
"#,
    )
    .expect("machine should parse")
}

#[test]
fn render_is_idempotent() {
    let s = sample_source();
    let m = sample_machine();
    let once = render_config(&s, &m).unwrap();
    let twice = render_config(&s, &m).unwrap();
    assert_eq!(once, twice, "repeated render must be byte-identical");
}

#[test]
fn render_has_managed_markers_and_blocks() {
    let text = render_config(&sample_source(), &sample_machine()).unwrap();
    assert!(
        text.contains("# BEGIN persona"),
        "missing BEGIN marker:\n{}",
        text
    );
    assert!(
        text.contains("# END persona"),
        "missing END marker:\n{}",
        text
    );
    assert!(text.contains("Host *\n"));
    assert!(text.contains("Host dev\n"));
    assert!(
        text.contains("192.0.2.9"),
        "hostvar not substituted:\n{}",
        text
    );
}

#[test]
fn ensure_include_adds_at_top_then_idempotent() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config");
    std::fs::write(&cfg_path, "Host manual\n    User x\n").unwrap();

    assert_eq!(
        ensure_include(&cfg_path).unwrap(),
        true,
        "first call should add the line"
    );
    let after = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(
        after
            .lines()
            .next()
            .unwrap()
            .starts_with("Include persona.conf"),
        "Include must be first line, got: {:?}",
        after
    );
    assert!(
        after.contains("Host manual"),
        "original content must be preserved"
    );

    assert_eq!(
        ensure_include(&cfg_path).unwrap(),
        false,
        "second call must be a no-op"
    );
}

#[test]
fn ensure_include_detects_existing_regardless_of_path_form() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config");
    // user wrote it with an absolute-ish form; basename still matches persona.conf
    std::fs::write(&cfg_path, "Include ~/.ssh/persona.conf\n").unwrap();
    assert_eq!(
        ensure_include(&cfg_path).unwrap(),
        false,
        "should detect existing include"
    );
}

#[test]
fn ensure_include_creates_config_when_absent() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config");
    assert_eq!(ensure_include(&cfg_path).unwrap(), true);
    let after = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(after.contains("Include persona.conf"));
}

#[test]
fn write_snippet_creates_parent_dirs() {
    let dir = tempdir().unwrap();
    let snip = dir.path().join(".ssh").join("persona.conf");
    write_snippet(&snip, "hello").unwrap();
    assert_eq!(std::fs::read_to_string(&snip).unwrap(), "hello");
}

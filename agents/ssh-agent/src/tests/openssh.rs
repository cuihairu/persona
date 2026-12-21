//! Opt-in Windows OpenSSH client/server acceptance for destination-bound keys.
//! Run with:
//! `cargo test -p persona-ssh-agent openssh_client_authenticates_with_verified_target -- --ignored --nocapture`

use super::*;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

struct SshdProcess(Child);

fn openssh_binary(name: &str) -> std::path::PathBuf {
    let system_binary = std::env::var_os("WINDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("OpenSSH")
        .join(format!("{name}.exe"));
    if system_binary.is_file() {
        system_binary
    } else {
        std::path::PathBuf::from(format!("{name}.exe"))
    }
}

impl Drop for SshdProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "requires the Windows OpenSSH client and sshd binaries"]
async fn openssh_client_authenticates_with_verified_target() {
    let _guard = env_lock();
    std::env::remove_var("PERSONA_AGENT_TARGET_HOST");
    std::env::remove_var("PERSONA_AGENT_TARGET_HOST_HINT");
    std::env::remove_var("SSH_CONNECTION");

    let dir = tempfile::tempdir().unwrap();
    let host_key_path = dir.path().join("host_ed25519");
    let authorized_keys_path = dir.path().join("authorized_keys");
    let known_hosts_path = dir.path().join("known_hosts");
    let sshd_config_path = dir.path().join("sshd_config");
    let sshd_log_path = dir.path().join("sshd.log");
    let client_config_path = dir.path().join("ssh_config");

    let (key, _) = make_ed25519_key("OpenSSH destination test key");
    let client_pub = format!(
        "ssh-ed25519 {} persona-session-bind-test\n",
        BASE64.encode(&key.public_blob)
    );
    std::fs::write(&authorized_keys_path, client_pub).unwrap();

    let keygen = Command::new(openssh_binary("ssh-keygen"))
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&host_key_path)
        .output()
        .expect("Windows OpenSSH ssh-keygen must be installed");
    assert!(
        keygen.status.success(),
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let host_pub_line = std::fs::read_to_string(host_key_path.with_extension("pub")).unwrap();
    let host_pub = ssh_key::PublicKey::from_openssh(host_pub_line.trim()).unwrap();
    let host_blob = host_pub.to_bytes().unwrap();
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let target_host = format!("[127.0.0.1]:{port}");
    std::fs::write(
        &known_hosts_path,
        format!("{target_host} {}\n", host_pub_line.trim()),
    )
    .unwrap();

    let config_path = |path: &std::path::Path| path.to_string_lossy().replace('\\', "/");
    let sshd_config = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nAuthorizedKeysFile {}\nPubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nStrictModes no\nPermitTTY no\nLogLevel VERBOSE\n",
        config_path(&host_key_path),
        config_path(&dir.path().join("sshd.pid")),
        config_path(&authorized_keys_path),
    );
    std::fs::write(&sshd_config_path, sshd_config).unwrap();
    let validation = Command::new(openssh_binary("sshd"))
        .arg("-t")
        .arg("-f")
        .arg(&sshd_config_path)
        .output()
        .expect("Windows OpenSSH sshd must be installed");
    assert!(
        validation.status.success(),
        "sshd config invalid: {}",
        String::from_utf8_lossy(&validation.stderr)
    );

    std::fs::write(&client_config_path, "Host *\n  BatchMode yes\n").unwrap();
    let sshd_log = std::fs::File::create(&sshd_log_path).unwrap();
    let sshd = Command::new(openssh_binary("sshd"))
        .arg("-D")
        .arg("-e")
        .arg("-f")
        .arg(&sshd_config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(sshd_log))
        .spawn()
        .expect("start temporary Windows OpenSSH server");
    let mut _sshd = SshdProcess(sshd);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        if let Some(status) = _sshd.0.try_wait().unwrap() {
            let log = std::fs::read_to_string(&sshd_log_path).unwrap_or_default();
            panic!("temporary sshd exited ({status}):\n{log}");
        }
        assert!(
            Instant::now() < deadline,
            "temporary sshd did not start:\n{}",
            std::fs::read_to_string(&sshd_log_path).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    std::env::set_var("PERSONA_KNOWN_HOSTS_FILE", &known_hosts_path);
    assert!(
        crate::context::host_key_matches_known_hosts(&target_host, &host_blob),
        "temporary known_hosts entry should match the sshd target host key"
    );
    let mut policy = policy::SigningPolicy::default();
    policy.key_bindings.insert(
        key.credential_id.to_string(),
        policy::SshKeyBinding {
            identity_id: key.identity_id.to_string(),
            target_host: target_host.clone(),
        },
    );
    let biometric: Arc<dyn BiometricProvider> =
        Arc::new(persona_core::MockBiometricProvider::default());
    let agent = agent_with_policy(vec![key], policy, biometric);
    let pipe_id = format!(
        "persona-ssh-bind-e2e-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    );
    let mut listener = crate::transport::AgentListener::bind(std::path::Path::new(&pipe_id))
        .await
        .unwrap();
    let pipe_name = listener.address();
    let agent_server = tokio::spawn(async move {
        loop {
            let stream = listener.accept().await?;
            let mut connection_agent = agent.clone_shallow();
            tokio::spawn(async move {
                let _ = handle_connection(&mut connection_agent, stream).await;
            });
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    });

    // Exercise a real OpenSSH key exchange and publickey-hostbound sign
    // request. The host key and KEX signature originate from the test sshd;
    // the key signature can succeed only if session-bind reaches this pipe and
    // its verified host key matches the configured target and known_hosts.
    let mut client = Command::new(openssh_binary("ssh"))
        .arg("-F")
        .arg(&client_config_path)
        .arg("-vv")
        .arg("-N")
        .arg("-p")
        .arg(port.to_string())
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known_hosts_path.display()))
        .args([
            "-o",
            "GlobalKnownHostsFile=NUL",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentitiesOnly=no",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "GSSAPIAuthentication=no",
            "-o",
            "ConnectTimeout=5",
        ])
        .arg(format!("{}@127.0.0.1", std::env::var("USERNAME").unwrap()))
        .env("SSH_AUTH_SOCK", &pipe_name)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start Windows OpenSSH client");
    let stderr = client.stderr.take().unwrap();
    let (line_tx, line_rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if line_tx.send(line).is_err() {
                break;
            }
        }
    });

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut ssh_output = Vec::new();
    let authenticated = loop {
        while let Ok(line) = line_rx.try_recv() {
            let ok = line.contains("Authenticated to 127.0.0.1");
            ssh_output.push(line);
            if ok {
                break;
            }
        }
        if ssh_output
            .iter()
            .any(|line| line.contains("Authenticated to 127.0.0.1"))
        {
            break true;
        }
        if let Some(status) = client.try_wait().unwrap() {
            while let Ok(line) = line_rx.try_recv() {
                ssh_output.push(line);
            }
            assert!(
                false,
                "OpenSSH exited before authentication ({status}):\n{}",
                ssh_output.join("\n")
            );
        }
        assert!(
            Instant::now() < deadline,
            "OpenSSH did not authenticate in time:\n{}",
            ssh_output.join("\n")
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(authenticated);
    client.kill().unwrap();
    let _ = client.wait();
    std::env::remove_var("PERSONA_KNOWN_HOSTS_FILE");
    agent_server.abort();
    let _ = agent_server.await;

    let server_log = std::fs::read_to_string(&sshd_log_path).unwrap_or_default();
    assert!(
        server_log.contains("Accepted publickey"),
        "sshd did not accept the agent key:\n{server_log}"
    );
    assert!(
        ssh_output
            .iter()
            .any(|line| line.contains("Authenticated to 127.0.0.1")),
        "OpenSSH authentication evidence missing"
    );
}

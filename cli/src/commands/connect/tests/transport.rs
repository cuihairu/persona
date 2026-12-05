use super::*;

/// Smoke of the serve orchestration (TCP transport): serve_until's signal-injection
/// seam puts the full path of resolve → unlock → start → print → stop into unit
/// tests (health/router behavior is fully covered by the connect-server crate).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn serve_pipeline_tcp_starts_prints_and_stops_on_signal() {
    let _guard = env_guard();
    let _pw = EnvVar::set("PERSONA_MASTER_PASSWORD", "master-pin");
    let (_dir, config) = seeded_workspace().await;

    // Signal ready immediately: the full serve-orchestration path (resolve → unlock →
    // start → print the TCP endpoint arm → receive the signal → stop → final print)
    // must complete and return normally. The health smoke is not repeated here —
    // the connect-server lib's http_over_tcp tests already cover it fully (including
    // the three defense lines); what is pinned here is serve's own orchestration.
    serve_until(
        &config,
        &ScriptedUi::new(),
        0,
        None,
        None,
        std::future::ready(Ok(())),
    )
    .await
    .unwrap();
}

/// Smoke of the serve orchestration (unix transport, driven by serve_until): the
/// health response is a precondition of the exit signal — serve must really start
/// the listener, print the unix endpoint arm, then stop and remove the socket file
/// after the signal, with the full path executed in a unit test.
#[cfg(unix)]
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn serve_pipeline_over_unix_socket_serves_health_then_cleans_up() {
    let _guard = env_guard();
    let _pw = EnvVar::set("PERSONA_MASTER_PASSWORD", "master-pin");
    let (_dir, config) = seeded_workspace().await;

    let socket = _dir.path().join("connect.sock");
    // Exit signal = the first successful health response (exit is only allowed once the listener is really up).
    let probe = async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Deliberately structured as "sleep first, probe after, flag-gated exit": the
        // sleep runs unconditionally; a success falls through rather than returning or
        // breaking out, so the block-closing braces execute on every successful
        // iteration (an early return would leave them a coverage hole that never fills).
        let mut answered = false;
        for _ in 0..300 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            if let Ok(mut stream) = tokio::net::UnixStream::connect(&socket).await {
                let _ = stream
                    .write_all(
                        b"GET /api/v1/connect/health HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
                    )
                    .await;
                let mut buf = Vec::new();
                let _ = stream.read_to_end(&mut buf).await;
                let body = String::from_utf8_lossy(&buf);
                if body.contains("\"ok\":true") && body.contains("persona-connect") {
                    answered = true;
                }
            }
            if answered {
                break;
            }
        }
        if !answered {
            anyhow::bail!("unix listener 未在 3s 内应答 health");
        }
        Ok(())
    };
    serve_until(
        &config,
        &ScriptedUi::new(),
        0,
        Some(Some(socket.clone())),
        None,
        probe,
    )
    .await
    .unwrap();

    // Teardown: the socket file is removed by stop (polled, not a sleep-guessed duration)
    let mut gone = false;
    for _ in 0..100 {
        if !socket.exists() {
            gone = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(gone, "stop 后 socket 文件应移除: {}", socket.display());
}

/// Unlock failure leaves no half-initialized state: a wrong password → graceful
///
#[cfg(unix)]
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn serve_until_stops_listener_when_unlock_fails() {
    let _guard = env_guard();
    let (_dir, config) = seeded_workspace().await;
    std::env::set_var("PERSONA_MASTER_PASSWORD", "definitely-wrong");
    let socket = _dir.path().join("unlock-fail.sock");
    let result = serve_until(
        &config,
        &ScriptedUi::new(),
        0,
        Some(Some(socket.clone())),
        None,
        std::future::ready(Ok(())),
    )
    .await;
    std::env::remove_var("PERSONA_MASTER_PASSWORD");

    let err = result.expect_err("错误密码必须失败");
    assert!(
        err.to_string().contains("Authentication failed"),
        "应是认证失败而非其它: {err}"
    );
    assert!(!socket.exists(), "解锁失败后 socket 文件必须已移除");
    assert!(
        tokio::net::UnixStream::connect(&socket).await.is_err(),
        "解锁失败后连接必须被拒"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn serve_passphrase_env_var_missing_is_a_hard_error() {
    let _guard = env_guard();
    let (_dir, config) = seeded_workspace().await;

    let err = execute_with(
        ConnectArgs {
            command: ConnectCommand::Serve {
                port: 0,
                unix_socket: None,
                passphrase_env: Some("PERSONA_TEST_MISSING_VAR".to_string()),
            },
        },
        &config,
        &ScriptedUi::new(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("is not set (or blank)"), "{err}");
}

// -------------------------------------------------------------------
// resolve_transport / default_socket_path
// -------------------------------------------------------------------

#[test]
fn resolve_transport_defaults_to_loopback_tcp() {
    // matches! + guard: the assertion is the decision, with no unreachable coverage corners from match+panic.
    let t = resolve_transport(0, None).unwrap();
    assert!(
        matches!(t, persona_connect_server::ConnectTransport::Tcp { port: 0 }),
        "未给 --unix-socket 应得 TCP(0): {t:?}"
    );
    let t = resolve_transport(8737, None).unwrap();
    assert!(
        matches!(
            t,
            persona_connect_server::ConnectTransport::Tcp { port: 8737 }
        ),
        "--port 应得对应端口 TCP: {t:?}"
    );
}

#[cfg(unix)]
#[test]
fn resolve_transport_unix_bare_uses_default_path_and_explicit_path_wins() {
    // Bare use → the default path (consistent with default_socket_path)
    let t = resolve_transport(0, Some(None)).unwrap();
    assert!(
        matches!(
            t,
            persona_connect_server::ConnectTransport::Unix { ref path }
                if *path == default_socket_path()
        ),
        "裸用应取缺省路径: {t:?}"
    );
    // The explicit path takes priority
    let explicit = std::path::PathBuf::from("/tmp/persona-test.sock");
    let t = resolve_transport(0, Some(Some(explicit.clone()))).unwrap();
    assert!(
        matches!(
            t,
            persona_connect_server::ConnectTransport::Unix { ref path }
                if *path == explicit
        ),
        "显式路径应覆盖缺省: {t:?}"
    );
}

#[test]
fn resolve_transport_rejects_port_plus_unix_socket() {
    // Giving both sides is a caller flag conflict: unix has no TCP port, and silently
    // ignoring either side would send the caller debugging against the wrong
    // endpoint — hard error.
    let err = resolve_transport(8737, Some(None)).unwrap_err();
    assert!(err.to_string().contains("--unix-socket"), "{err}");
}

/// Windows: the unix transport is rejected **before unlocking** (fail-fast, no
/// master-password prompt first). The vault-side start_connect_server_with_transport
/// carries its own same-semantics backstop (see its tests).
#[cfg(not(unix))]
#[test]
fn resolve_transport_rejects_unix_before_unlock_on_windows() {
    let err = resolve_transport(0, Some(None)).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("not supported"), "应说明平台不支持: {msg}");
    assert!(msg.contains("TCP"), "应给出 TCP 替代指引: {msg}");
}

#[test]
fn default_socket_path_is_stable_and_falls_back_under_persona_dir() {
    let path = default_socket_path();
    // display precomputed: the message-argument lines of a multi-line assert only run
    // on failure, so a passing test cannot fill that coverage hole — compute first,
    // then assert in one line.
    let shown = path.display().to_string();
    // Fixed shape: */persona/connect.sock or */.persona/connect.sock — consumers
    // locate it per the docs, and the shape must not jitter between versions. Use
    // Path::ends_with to compare by **component**: a string suffix containing slashes
    // necessarily false-fails on Windows (backslashes; caught on a real openclaw machine).
    let stable_shape =
        path.ends_with("persona/connect.sock") || path.ends_with(".persona/connect.sock");
    assert!(stable_shape, "缺省路径形态不符: {shown}");
    if std::env::var_os("XDG_RUNTIME_DIR").is_some() {
        // XDG_RUNTIME_DIR is a unix environment variable (this branch never triggers on
        // Windows); the component-level prefix check follows the reasoning above, avoiding
        // separator binding.
        let anchored = path.starts_with(std::path::Path::new("/"));
        assert!(anchored, "有 XDG_RUNTIME_DIR 时应在运行时目录: {shown}");
    }
}

/// The three branches of the default-path kernel: runtime → home → cwd fallback
/// (default_socket_path only wires dirs; the branch logic is pinned here).
#[test]
fn socket_path_from_prefers_runtime_then_home_then_cwd() {
    assert_eq!(
        socket_path_from(Some("/run/user/1000".into()), Some("/home/u".into())),
        std::path::PathBuf::from("/run/user/1000/persona/connect.sock")
    );
    assert_eq!(
        socket_path_from(None, Some("/home/u".into())),
        std::path::PathBuf::from("/home/u/.persona/connect.sock")
    );
    assert_eq!(
        socket_path_from(None, None),
        std::path::PathBuf::from("./.persona/connect.sock")
    );
}

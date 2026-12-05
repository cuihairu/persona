use super::*;

// ------------------------------------------------------------------ V1-QA-008

/// Resident memory in kB from /proc, None when unavailable (process gone, or
/// no /proc on non-Linux unix hosts — the soak degrades to operational-only
/// assertions there).
fn proc_rss_kb(pid: u32) -> Option<i64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.trim().trim_end_matches("kB").trim().parse().ok();
        }
    }
    None
}

/// Open file-descriptor count from /proc, same availability caveat as RSS.
fn proc_fd_count(pid: u32) -> Option<usize> {
    Some(std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?.count())
}

fn proc_sample(pid: u32) -> Option<(i64, usize)> {
    Some((proc_rss_kb(pid)?, proc_fd_count(pid)?))
}

/// Long-run background acceptance (todo V1-QA-008): drive the three
/// long-lived faces — Bridge NMH host, Connect serve, SSH agent daemon, each
/// a real OS process — through sustained request cycles while sampling RSS
/// and open-fd counts per cycle, and assert the trends stay bounded (no
/// handle leak, no runaway memory growth, no lock-state drift). The cycle
/// count is tunable via PERSONA_QA008_CYCLES for real soak runs; the default
/// keeps CI cheap while still exercising the trend-collection machinery
/// end to end. Per-cycle samples go to the report file next to TMPDIR so an
/// anomaly is localizable to a face, a metric and a cycle.
#[tokio::test]
async fn qa008_soak_trends_memory_handles_and_lock_state_stay_bounded() {
    let rig = seed_rig("qa008").await;
    let cycles: usize = std::env::var("PERSONA_QA008_CYCLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    const WARMUP: usize = 3;
    assert!(cycles > WARMUP, "PERSONA_QA008_CYCLES must exceed {WARMUP}");

    // Connect token issued by the desktop host face, for the data-plane leg.
    let desktop = desktop_host(&rig).await;
    let (token, _row) = desktop
        .create_connect_token(
            "qa-rig-soak".to_string(),
            persona_core::connect::ConnectTokenScope {
                identities: vec![identity_a_id(&rig)],
                item_types: vec![persona_core::connect::ConnectItemType::Password],
                verbs: vec![persona_core::connect::ConnectVerb::Read],
            },
            None,
            None,
        )
        .await
        .expect("desktop host face must issue the soak token");
    drop(desktop);

    // Face 1: the Bridge NMH host subprocess.
    let mut bridge = spawn_bridge(&rig);
    let bridge_pid = bridge.id();

    // Face 2: the Connect serve subprocess (async unlock: 503 until ready).
    let mut serve = std::process::Command::new(assert_cmd::cargo::cargo_bin("persona"))
        .arg("connect")
        .arg("serve")
        .arg("--port")
        .arg("0")
        .arg("--passphrase-env")
        .arg("PERSONA_MASTER_PASSWORD")
        .current_dir(&rig.ws)
        .env("HOME", &rig.home)
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the connect serve subprocess");
    let serve_pid = serve.id();
    let port = read_serve_port(&mut serve, &rig);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let (status, _) = connect_get(port, "/api/v1/connect/items", Some(&token)).await;
        if status == 200 {
            break;
        }
        assert!(
            status == 503,
            "soak connect face got an unexpected status {status} on {}",
            rig.db_path.display()
        );
        assert!(
            deadline > std::time::Instant::now(),
            "connect serve never unlocked within the deadline on {}",
            rig.db_path.display()
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    // Face 3: the SSH agent daemon as a real process, resolved the way the
    // product resolves it (next to the persona binary), driven over its real
    // socket. Its pidfile is the daemon's own identity record.
    let agent_bin = {
        let exe = assert_cmd::cargo::cargo_bin("persona");
        ["persona-ssh-agent"]
            .iter()
            .filter_map(|name| {
                [
                    exe.parent().unwrap().join(name),
                    exe.parent().unwrap().join("deps").join(name),
                ]
                .into_iter()
                .find(|candidate| candidate.is_file())
            })
            .next()
            .unwrap_or_else(|| {
                panic!(
                    "persona-ssh-agent binary not found near {}; cargo build --workspace must precede the soak",
                    exe.display()
                )
            })
    };
    let agent_state = rig._dir.path().join("agent-soak-state");
    std::fs::create_dir_all(&agent_state).expect("agent soak state dir");
    let agent_socket = agent_state.join("agent.socket");
    let mut agent_child = std::process::Command::new(&agent_bin)
        .env("PERSONA_DB_PATH", &rig.db_path)
        .env("PERSONA_AGENT_SOCKET_PATH", &agent_socket)
        .env("PERSONA_AGENT_STATE_DIR", &agent_state)
        .env("PERSONA_MASTER_PASSWORD", PASSWORD)
        .env("HOME", &rig.home)
        .env_remove("PERSONA_AGENT_IDENTITY")
        .env_remove("PERSONA_AGENT_TEST_KEY_SEED")
        .env_remove("PERSONA_AGENT_TEST_KEY_COMMENT")
        .env_remove("PERSONA_AGENT_REQUIRE_CONFIRM")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the persona-ssh-agent daemon subprocess");
    let pid_file = agent_state.join("ssh-agent.pid");
    let agent_pid = loop {
        let parsed = std::fs::read_to_string(&pid_file)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        if let Some(pid) = parsed {
            break pid;
        }
        assert!(
            agent_child.try_wait().expect("poll agent daemon").is_none(),
            "agent daemon exited before writing its pidfile on {}",
            rig.db_path.display()
        );
        assert!(
            deadline > std::time::Instant::now(),
            "agent pidfile never appeared on {}",
            rig.db_path.display()
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    let mut agent_stream = {
        let mut stream = None;
        for _ in 0..100 {
            if let Ok(s) = tokio::net::UnixStream::connect(&agent_socket).await {
                stream = Some(s);
                break;
            }
            // The daemon binds before loading keys: a connect failure can
            // mean it already died (stale binary vs. newer vault schema).
            // Surface its own words instead of a bare "socket never came up".
            if agent_child.try_wait().expect("poll agent daemon").is_some() {
                let mut stderr = String::new();
                if let Some(mut pipe) = agent_child.stderr.take() {
                    use std::io::Read as _;
                    let _ = pipe.read_to_string(&mut stderr);
                }
                panic!(
                    "agent daemon exited before serving on {} (socket {}): {}",
                    rig.db_path.display(),
                    agent_socket.display(),
                    stderr.trim()
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        stream.expect("agent client: socket never came up and the daemon is still alive")
    };

    // Sustained cycles: every face answers on every cycle, and no face drifts
    // the shared session state. Samples collected per cycle for the report.
    let mut rows: Vec<String> = Vec::with_capacity(cycles);
    let mut samples: Vec<[Option<(i64, usize)>; 3]> = Vec::with_capacity(cycles);
    for cycle in 0..cycles {
        let status = bridge_exchange(&mut bridge, "status", json!({}), &rig);
        assert_eq!(
            status["payload"]["locked"].as_bool(),
            Some(false),
            "cycle {cycle}: bridge lock state drifted on {}",
            rig.db_path.display()
        );
        let suggestions = bridge_exchange(
            &mut bridge,
            "get_suggestions",
            json!({ "origin": "https://example.com/login" }),
            &rig,
        );
        assert!(
            suggestions["ok"].as_bool() == Some(true)
                && suggestions["payload"]["items"]
                    .as_array()
                    .is_some_and(|items| !items.is_empty()),
            "cycle {cycle}: bridge suggestions broke on {}: {suggestions}",
            rig.db_path.display()
        );

        let body = sign_request_body(&rig.ssh_pub_blob, format!("soak-{cycle}").as_bytes());
        let resp = agent_exchange(&mut agent_stream, &body).await;
        assert_eq!(
            resp[0],
            SSH_AGENT_SIGN_RESPONSE,
            "cycle {cycle}: agent signing broke on {}",
            rig.db_path.display()
        );

        let (status, _) = connect_get(port, "/api/v1/connect/items", Some(&token)).await;
        assert_eq!(
            status,
            200,
            "cycle {cycle}: connect data plane broke on {}",
            rig.db_path.display()
        );

        let sample = [
            proc_sample(agent_pid),
            proc_sample(bridge_pid),
            proc_sample(serve_pid),
        ];
        let row = format!(
            "cycle {:03}  agent {:>8?}  bridge {:>8?}  connect {:>8?}  (rss_kb, open_fds)",
            cycle, sample[0], sample[1], sample[2],
        );
        eprintln!("{row}");
        rows.push(row);
        samples.push(sample);
    }

    // Trend assertions over the post-warmup window (allocator and socket
    // pools need a few cycles to reach steady state). A handle leak shows up
    // as fd counts ratcheting upward; a memory leak as sustained RSS growth.
    let faces = ["agent", "bridge", "connect"];
    if samples.iter().all(|sample| sample[0].is_some()) {
        for (face_index, face) in faces.iter().enumerate() {
            let series: Vec<(i64, usize)> = samples
                .iter()
                .filter_map(|sample| sample[face_index])
                .collect();
            let warmup_min_rss = series[..WARMUP].iter().map(|(rss, _)| *rss).min().unwrap();
            let steady = &series[WARMUP..];
            let max_rss = steady.iter().map(|(rss, _)| *rss).max().unwrap();
            let min_fds = series.iter().map(|(_, fds)| *fds).min().unwrap();
            let max_fds = series.iter().map(|(_, fds)| *fds).max().unwrap();
            assert!(
                max_rss <= warmup_min_rss * 2 + 8192,
                "{face} face memory grew beyond the soak bound: warmup min {warmup_min_rss} kB, steady max {max_rss} kB on {}",
                rig.db_path.display()
            );
            assert!(
                max_fds.saturating_sub(min_fds) <= 6,
                "{face} face handle count spread beyond the soak bound: min {min_fds}, max {max_fds} on {}",
                rig.db_path.display()
            );
        }
    } else {
        eprintln!("qa008: /proc unavailable on this host; operational trends asserted only");
    }

    // The trend record lands next to TMPDIR so anomalies stay localizable
    // after the rig's tempdir is gone; appended so repeat soaks accumulate.
    let report = std::env::temp_dir().join("persona-qa008-soak-report.txt");
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&report)
            .expect("open soak report");
        writeln!(
            file,
            "== qa008 soak {} cycles={} ==",
            chrono::Utc::now().to_rfc3339(),
            cycles
        )
        .unwrap();
        for row in &rows {
            writeln!(file, "{row}").unwrap();
        }
    }
    eprintln!("qa008: trend report at {}", report.display());

    let _ = bridge.kill();
    let _ = bridge.wait();
    let _ = serve.kill();
    let _ = serve.wait();
    let _ = agent_child.kill();
    let _ = agent_child.wait();
}

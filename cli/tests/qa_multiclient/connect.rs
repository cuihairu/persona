use super::*;

// ------------------------------------------------------------------ V1-QA-005

/// Connect revocation against real clients (reusing the existing Connect
/// revocation regression's semantics, todo V1-QA-005): the desktop face
/// issues two tokens with disjoint identity scopes, a real `persona connect
/// serve` subprocess serves the data plane, and an HTTP client in this test
/// process plays the other machine's client. Revoking token X makes its very
/// next request fail with 401 (identical for unknown tokens, no cache
/// window), while the untouched control token Y keeps working within its
/// own authorization.
#[tokio::test]
// ENV_LOCK deliberately spans the async body (see qa001).
#[allow(clippy::await_holding_lock)]
async fn qa005_connect_revocation_hits_the_real_client_on_the_next_request() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rig = seed_rig("qa005").await;

    // Second identity with its own credential, for the control token's scope.
    let mut secondary = desktop_host(&rig).await;
    let identity_b = secondary
        .create_identity("qa-rig-secondary".to_string(), IdentityType::Personal)
        .await
        .expect("desktop host face must create the second identity");
    attach_login_credential(
        &rig.db_path,
        &mut secondary,
        identity_b.id,
        "Bank Login",
        "https://bank.example.com/login",
    )
    .await;

    let scope_for = |id: uuid::Uuid| persona_core::connect::ConnectTokenScope {
        identities: vec![id],
        item_types: vec![persona_core::connect::ConnectItemType::Password],
        verbs: vec![persona_core::connect::ConnectVerb::Read],
    };
    let (token_x, row_x) = secondary
        .create_connect_token(
            "qa-rig-revoked".to_string(),
            scope_for(identity_a_id(&rig)),
            None,
            None,
        )
        .await
        .expect("desktop host face must issue the revoked-token");
    let (token_y, _row_y) = secondary
        .create_connect_token(
            "qa-rig-control".to_string(),
            scope_for(identity_b.id),
            None,
            None,
        )
        .await
        .expect("desktop host face must issue the control token");
    drop(secondary);

    // Real Connect server as its own process (loopback TCP, port assigned
    // by the OS and printed on stdout).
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
    let port = read_serve_port(&mut serve, &rig);

    // Token X reaches its scope while it is still valid (the server starts
    // unlocking asynchronously: 503 until then).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let (status, _) = connect_get(port, "/api/v1/connect/identities", Some(&token_x)).await;
        if status == 200 {
            break;
        }
        assert!(
            status == 503,
            "connect client (token X) got an unexpected status {status} on {}",
            rig.db_path.display()
        );
        assert!(
            deadline > std::time::Instant::now(),
            "connect serve never unlocked within the deadline on {}",
            rig.db_path.display()
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    // Scope enforcement for both tokens: each sees exactly its own identity.
    let (status, body) = connect_get(port, "/api/v1/connect/identities", Some(&token_x)).await;
    assert_eq!(
        status,
        200,
        "connect client (token X) identities list on {}",
        rig.db_path.display()
    );
    let text = body.to_string();
    assert!(
        text.contains("qa-rig-qa005") && !text.contains("qa-rig-secondary"),
        "connect client (token X) must see only identity A on {}: {body}",
        rig.db_path.display()
    );
    let (status, body) = connect_get(port, "/api/v1/connect/items", Some(&token_y)).await;
    assert_eq!(
        status,
        200,
        "connect client (control token) items list on {}",
        rig.db_path.display()
    );
    let text = body.to_string();
    assert!(
        text.contains("Bank Login") && !text.contains("Example Login"),
        "connect client (control token) must only reach identity B's items on {}: {body}",
        rig.db_path.display()
    );

    // ---- the desktop face revokes token X ----
    {
        let desktop = desktop_host(&rig).await;
        let revoked = desktop
            .revoke_connect_token(&row_x.id)
            .await
            .expect("desktop host face must revoke the token");
        assert!(
            revoked,
            "revoking token {} on {} must succeed",
            row_x.id,
            rig.db_path.display()
        );
    }

    // The client still holding X's plaintext gets 401 on the very next
    // request (revoked and unknown tokens are indistinguishable, no cache).
    let (status, _) = connect_get(port, "/api/v1/connect/identities", Some(&token_x)).await;
    assert_eq!(
        status,
        401,
        "connect client (revoked token X) must fail immediately after revocation on {}",
        rig.db_path.display()
    );

    // The control token keeps working within its own authorization.
    let (status, body) = connect_get(port, "/api/v1/connect/items", Some(&token_y)).await;
    assert_eq!(
        status,
        200,
        "connect client (control token) must keep working after X's revocation on {}: {body}",
        rig.db_path.display()
    );
    assert!(
        body.to_string().contains("Bank Login"),
        "connect client (control token) must still serve its scope on {}: {body}",
        rig.db_path.display()
    );

    let _ = serve.kill();
    let _ = serve.wait();
}

/// The active identity seeded by [`seed_rig`], for scope construction.
pub(super) fn identity_a_id(rig: &Rig) -> uuid::Uuid {
    uuid::Uuid::parse_str(&rig.identity_id).expect("parse the seeded identity id")
}

/// One Connect data-plane request over loopback HTTP. No `Origin` header is
/// sent (a browser origin is rejected with 403 by design) and proxy env vars
/// are ignored so the request cannot leave loopback.
pub(super) async fn connect_get(port: u16, path: &str, token: Option<&str>) -> (u16, Value) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("build the loopback http client");
    let mut req = client.get(format!("http://127.0.0.1:{port}{path}"));
    if let Some(token) = token {
        req = req.header("Authorization", format!("Bearer {token}"));
    }
    let resp = req.send().await.expect("connect data-plane request");
    let status = resp.status().as_u16();
    let body = resp.json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

/// Wait for the serve subprocess to print its assigned port. std blocking
/// IO on a helper thread (ChildStdout is not AsyncRead; the channel handoff
/// keeps the async body free of blocking reads past this point).
pub(super) fn read_serve_port(serve: &mut std::process::Child, rig: &Rig) -> u16 {
    let stdout = serve.stdout.take().expect("serve stdout");
    let (tx, rx) = std::sync::mpsc::channel();
    let db = rig.db_path.clone();
    std::thread::spawn(move || {
        let reader = std::io::BufReader::new(stdout);
        for line in reader.lines() {
            let line = match line {
                Ok(line) => line,
                Err(_) => break,
            };
            if let Some(rest) = line.strip_prefix("\u{1f50c} Connect listener on http://127.0.0.1:")
            {
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                let _ = tx.send(digits);
                break;
            }
        }
    });
    let digits = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("connect serve never printed its port on {}", db.display()));
    digits.parse().unwrap_or_else(|_| {
        panic!(
            "connect serve printed an unparseable port `{digits}` on {}",
            db.display()
        )
    })
}

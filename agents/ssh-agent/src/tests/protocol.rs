#[cfg(unix)]
use super::*;
#[cfg(windows)]
use super::*;

#[cfg(unix)]
#[tokio::test]
async fn handle_connection_replies_failure_for_unsupported_type() {
    use byteorder::{BigEndian, ByteOrder};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("unsupported.sock");
    let mut listener = crate::transport::AgentListener::bind(&sock_path)
        .await
        .unwrap();
    let mut agent = make_test_agent(vec![]);

    let server = tokio::spawn(async move {
        let stream = listener.accept().await.unwrap();
        handle_connection(&mut agent, stream).await
    });

    let mut client = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    // Empty payload is skipped entirely.
    client.write_all(&0u32.to_be_bytes()).await.unwrap();
    // Unsupported type (9) gets a failure packet (5).
    let mut req = vec![0u8; 5];
    BigEndian::write_u32(&mut req[0..4], 1);
    req[4] = 9u8;
    client.write_all(&req).await.unwrap();

    let mut len_buf = [0u8; 4];
    client.read_exact(&mut len_buf).await.unwrap();
    let mut resp = vec![0u8; BigEndian::read_u32(&len_buf) as usize];
    client.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp[0], 5u8);

    // Truncated packet body (declared 16, sent 2) -> connection errors out.
    client.write_all(&16u32.to_be_bytes()).await.unwrap();
    client.write_all(b"xy").await.unwrap();
    drop(client);

    let result = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;
    let handler = result.expect("server should finish").unwrap();
    assert!(handler.is_err(), "truncated body must surface an error");
}

// ------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn handle_connection_sign_request_roundtrip() {
    use byteorder::{BigEndian, ByteOrder};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _guard = env_lock();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("audit.db");
    std::env::set_var("PERSONA_DB_PATH", &db_path);
    std::env::remove_var("PERSONA_AGENT_TARGET_HOST");

    let sock_path = dir.path().join("sign.sock");
    let mut listener = crate::transport::AgentListener::bind(&sock_path)
        .await
        .unwrap();
    let (k, verifying) = make_ed25519_key("signer");
    let mut agent = make_test_agent(vec![k.clone()]);

    let server = tokio::spawn(async move {
        let stream = listener.accept().await.unwrap();
        handle_connection(&mut agent, stream).await
    });

    let mut client = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    let payload = sign_payload_for(&k, b"frame-payload");
    let mut req = Vec::new();
    req.extend_from_slice(&((payload.len() + 1) as u32).to_be_bytes());
    req.push(13u8); // SSH_AGENTC_SIGN_REQUEST
    req.extend_from_slice(&payload);
    client.write_all(&req).await.unwrap();

    let mut len_buf = [0u8; 4];
    client.read_exact(&mut len_buf).await.unwrap();
    let mut resp = vec![0u8; BigEndian::read_u32(&len_buf) as usize];
    client.read_exact(&mut resp).await.unwrap();
    std::env::remove_var("PERSONA_DB_PATH");
    drop(client);

    assert_eq!(resp[0], 14u8, "signature answer");
    let mut slice: &[u8] = &resp[1..];
    let sig_blob = read_ssh_string(&mut slice).unwrap();
    let mut s: &[u8] = &sig_blob;
    let algo = read_ssh_string(&mut s).unwrap();
    let sig_bytes = read_ssh_string(&mut s).unwrap();
    assert_eq!(algo, b"ssh-ed25519");
    let sig = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();
    verifying.verify_strict(b"frame-payload", &sig).unwrap();

    let handler = tokio::time::timeout(std::time::Duration::from_secs(2), server)
        .await
        .expect("server should finish")
        .unwrap();
    handler.unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn handle_connection_accepts_one_verified_session_bind_per_pipe() {
    use ed25519_dalek::Signer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ClientOptions;

    async fn read_response(
        client: &mut tokio::net::windows::named_pipe::NamedPipeClient,
    ) -> Vec<u8> {
        let mut len = [0u8; 4];
        client.read_exact(&mut len).await.unwrap();
        let mut body = vec![0; u32::from_be_bytes(len) as usize];
        client.read_exact(&mut body).await.unwrap();
        body
    }

    let name = format!(
        "persona-session-bind-test-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    );
    let mut listener = crate::transport::AgentListener::bind(std::path::Path::new(&name))
        .await
        .unwrap();
    let pipe_name = listener.address();
    let mut agent = make_test_agent(vec![]);
    let server = tokio::spawn(async move {
        let stream = listener.accept().await.unwrap();
        handle_connection(&mut agent, stream).await
    });

    let signer = ed25519_dalek::SigningKey::from_bytes(&[101u8; 32]);
    let session_id = b"windows named-pipe session-bind test";
    let mut host_key = Vec::new();
    write_ssh_string(&mut host_key, b"ssh-ed25519").unwrap();
    write_ssh_string(&mut host_key, &signer.verifying_key().to_bytes()).unwrap();
    let signature = signer.sign(session_id);
    let mut signature_blob = Vec::new();
    write_ssh_string(&mut signature_blob, b"ssh-ed25519").unwrap();
    write_ssh_string(&mut signature_blob, &signature.to_bytes()).unwrap();

    let mut extension = vec![27u8]; // SSH_AGENTC_EXTENSION
    write_ssh_string(&mut extension, b"session-bind@openssh.com").unwrap();
    write_ssh_string(&mut extension, &host_key).unwrap();
    write_ssh_string(&mut extension, session_id).unwrap();
    write_ssh_string(&mut extension, &signature_blob).unwrap();
    extension.push(0); // is_forwarding = false
    let mut request = Vec::new();
    request.extend_from_slice(&(extension.len() as u32).to_be_bytes());
    request.extend_from_slice(&extension);

    let client_task = tokio::spawn(async move {
        let mut client = ClientOptions::new().open(&pipe_name).unwrap();

        client.write_all(&request).await.unwrap();
        let first = read_response(&mut client).await;
        client.write_all(&request).await.unwrap();
        let duplicate = read_response(&mut client).await;
        (first, duplicate)
    });

    let (first, duplicate) = client_task.await.unwrap();
    assert_eq!(first, [6], "valid session binding should be accepted");
    assert_eq!(duplicate, [5], "duplicate binding on one pipe must fail");
    server.await.unwrap().unwrap();
}

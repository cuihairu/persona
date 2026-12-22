use super::*;

/// SSH agent wire-protocol maximum frame size (u32 length prefix is attacker-
/// controlled from the socket; a 4-byte header must not drive an unbounded
/// allocation. Mirrors the bounds-checking convention of `read_ssh_string`).
const MAX_AGENT_PKT_LEN: usize = 16 * 1024 * 1024;

pub async fn handle_connection(agent: &mut Agent, mut stream: AgentStream) -> Result<()> {
    use byteorder::{BigEndian, ByteOrder};
    let mut session_binding: Option<SessionBinding> = None;
    loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let pkt_len = BigEndian::read_u32(&len_buf) as usize;
        if pkt_len > MAX_AGENT_PKT_LEN {
            // Malformed/oversized frame from a peer: drop the connection rather
            // than attempting a huge allocation from a 4-byte length prefix.
            warn!(
                pkt_len,
                "agent frame exceeds MAX_AGENT_PKT_LEN, dropping connection"
            );
            break;
        }
        let mut pkt = vec![0u8; pkt_len];
        stream.read_exact(&mut pkt).await?;
        if pkt.is_empty() {
            continue;
        }
        let msg_type = pkt[0];
        match msg_type {
            11 => {
                // SSH_AGENTC_REQUEST_IDENTITIES
                let resp = agent.identities_answer().await?;
                stream.write_all(&resp).await?;
            }
            13 => {
                // SSH_AGENTC_SIGN_REQUEST
                let resp = agent
                    .sign_response_with_session(&pkt[1..], session_binding.as_ref())
                    .await?;
                stream.write_all(&resp).await?;
            }
            27 => {
                // SSH_AGENTC_EXTENSION: OpenSSH session-bind provides a
                // host-key-authenticated SSH session context on this socket.
                match parse_session_bind(&pkt[1..]) {
                    Ok(binding) if session_binding.is_none() => {
                        session_binding = Some(binding);
                        stream.write_all(&wrap_packet(vec![6])).await?; // SSH_AGENT_SUCCESS
                    }
                    _ => stream.write_all(&failure_packet()).await?,
                }
            }
            other => {
                warn!("Unsupported message type: {}", other);
                // send failure (5)
                let mut out = vec![0u8; 5];
                BigEndian::write_u32(&mut out[0..4], 1);
                out[4] = 5u8;
                stream.write_all(&out).await?;
            }
        }
    }
    Ok(())
}

/// Host context authenticated by OpenSSH's session-bind extension. The
/// session id is checked again against publickey-hostbound sign requests so a
/// replayed binding cannot authorize a different SSH connection.
#[derive(Debug, Clone)]
pub(crate) struct SessionBinding {
    pub host_key: Vec<u8>,
    pub session_id: Vec<u8>,
    pub is_forwarding: bool,
}

fn parse_session_bind(payload: &[u8]) -> Result<SessionBinding> {
    use byteorder::ReadBytesExt;
    let mut payload = payload;
    let extension = read_ssh_string(&mut payload)?;
    if extension != b"session-bind@openssh.com" {
        anyhow::bail!("unsupported SSH agent extension");
    }
    let host_key = read_ssh_string(&mut payload)?;
    let session_id = read_ssh_string(&mut payload)?;
    let signature = read_ssh_string(&mut payload)?;
    let forwarding = payload.read_u8()?;
    if forwarding > 1 || !payload.is_empty() || session_id.is_empty() {
        anyhow::bail!("malformed SSH session-bind extension");
    }
    let key = ssh_key::PublicKey::from_bytes(&host_key)?;
    let signature = ssh_key::Signature::try_from(signature.as_slice())?;
    use signature::Verifier;
    Verifier::verify(&key, &session_id, &signature)?;
    Ok(SessionBinding {
        host_key,
        session_id,
        is_forwarding: forwarding == 1,
    })
}

/// Check the host-bound public-key authentication request the agent was asked
/// to sign. Ordinary publickey authentication has no destination host key and
/// therefore cannot satisfy a Persona key-to-host binding.
pub(crate) fn session_matches_userauth_request(
    session: &SessionBinding,
    signed_data: &[u8],
) -> bool {
    let mut data = signed_data;
    let Ok(session_id) = read_ssh_string(&mut data) else {
        return false;
    };
    if session_id != session.session_id || data.first() != Some(&50) {
        return false;
    }
    data = &data[1..]; // SSH_MSG_USERAUTH_REQUEST
    let parsed = (|| -> Result<Vec<u8>> {
        let _username = read_ssh_string(&mut data)?;
        let service = read_ssh_string(&mut data)?;
        let method = read_ssh_string(&mut data)?;
        let has_signature = *data
            .first()
            .ok_or_else(|| anyhow::anyhow!("missing signature flag"))?;
        data = &data[1..];
        if service != b"ssh-connection"
            || method != b"publickey-hostbound-v00@openssh.com"
            || has_signature != 1
        {
            anyhow::bail!("not a signed host-bound publickey request");
        }
        let _algorithm = read_ssh_string(&mut data)?;
        let _public_key = read_ssh_string(&mut data)?;
        let host_key = read_ssh_string(&mut data)?;
        if !data.is_empty() {
            anyhow::bail!("trailing bytes in host-bound request");
        }
        Ok(host_key)
    })();
    parsed.is_ok_and(|host_key| host_key == session.host_key)
}

pub(super) fn wrap_packet(payload: Vec<u8>) -> Vec<u8> {
    use byteorder::{BigEndian, ByteOrder};
    let len = payload.len() as u32;
    let mut out = vec![0u8; 4];
    BigEndian::write_u32(&mut out[0..4], len);
    out.extend_from_slice(&payload);
    out
}

pub(super) fn write_ssh_string(buf: &mut Vec<u8>, s: &[u8]) -> Result<()> {
    use byteorder::{BigEndian, WriteBytesExt};
    buf.write_u32::<BigEndian>(s.len() as u32)?;
    buf.extend_from_slice(s);
    Ok(())
}

pub(super) fn read_ssh_string(buf: &mut &[u8]) -> Result<Vec<u8>> {
    use byteorder::{BigEndian, ReadBytesExt};
    let len = buf.read_u32::<BigEndian>()? as usize;
    if buf.len() < len {
        anyhow::bail!("ssh string length out of bounds");
    }
    let (s, rest) = buf.split_at(len);
    *buf = rest;
    Ok(s.to_vec())
}

pub(super) fn failure_packet() -> Vec<u8> {
    use byteorder::{BigEndian, ByteOrder};
    let mut out = vec![0u8; 5];
    BigEndian::write_u32(&mut out[0..4], 1);
    out[4] = 5u8;
    out
}

#[cfg(test)]
mod session_bind_tests {
    use super::*;
    use ed25519_dalek::Signer;

    #[test]
    fn session_bind_verifies_host_signature_and_rejects_tampering() {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[73u8; 32]);
        let mut host_key = Vec::new();
        write_ssh_string(&mut host_key, b"ssh-ed25519").unwrap();
        write_ssh_string(&mut host_key, &signer.verifying_key().to_bytes()).unwrap();
        let session_id = b"exchange-hash";
        let signature = signer.sign(session_id);
        let mut signature_blob = Vec::new();
        write_ssh_string(&mut signature_blob, b"ssh-ed25519").unwrap();
        write_ssh_string(&mut signature_blob, &signature.to_bytes()).unwrap();

        let mut payload = Vec::new();
        write_ssh_string(&mut payload, b"session-bind@openssh.com").unwrap();
        write_ssh_string(&mut payload, &host_key).unwrap();
        write_ssh_string(&mut payload, session_id).unwrap();
        write_ssh_string(&mut payload, &signature_blob).unwrap();
        payload.push(0);
        let binding = parse_session_bind(&payload).unwrap();
        assert_eq!(binding.host_key, host_key);
        assert_eq!(binding.session_id, session_id);
        assert!(!binding.is_forwarding);

        let tampered_id = b"different-session";
        let mut tampered = Vec::new();
        write_ssh_string(&mut tampered, b"session-bind@openssh.com").unwrap();
        write_ssh_string(&mut tampered, &host_key).unwrap();
        write_ssh_string(&mut tampered, tampered_id).unwrap();
        write_ssh_string(&mut tampered, &signature_blob).unwrap();
        tampered.push(0);
        assert!(parse_session_bind(&tampered).is_err());
    }
}

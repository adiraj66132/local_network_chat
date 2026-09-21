use crate::crypto::{self, Identity};
use crate::storage::AppDb;
use crate::types::DeviceId;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

pub struct AppState {
    pub db: Arc<Mutex<AppDb>>,
    pub id: Arc<Identity>,
    /// device_id -> (ip, listen_port) learned via discovery or manual entry
    pub endpoints: Arc<Mutex<HashMap<DeviceId, (IpAddr, u16)>>>,
    /// when set, we actively seek this peer to complete pairing (join flow)
    pub join_target: Arc<Mutex<Option<(DeviceId, Vec<u8>)>>>,
    pub active: Arc<Mutex<HashSet<DeviceId>>>,
}

/// Plaintext greeting exchanged before the encrypted channel opens.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct PlainHello {
    pub device_id: DeviceId,
    pub pubkey: Vec<u8>,
    pub listen_port: u16,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct DiscoveryBeacon {
    pub device_id: DeviceId,
    pub listen_port: u16,
}

pub async fn write_frame<W: tokio::io::AsyncWriteExt + Unpin>(
    w: &mut W,
    data: &[u8],
) -> anyhow::Result<()> {
    let len = (data.len() as u32).to_be_bytes();
    w.write_all(&len).await?;
    w.write_all(data).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R: tokio::io::AsyncReadExt + Unpin>(r: &mut R) -> anyhow::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let n = u32::from_be_bytes(len) as usize;
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Parse a peer address seen by `session` into (ip, port).
/// Inbound passes bare ip ("1.2.3.4"), outbound passes "ip:port".
pub fn parse_endpoint(peer_addr: &str, listen_port: u16) -> Option<(IpAddr, u16)> {
    if let Ok(sa) = peer_addr.parse::<std::net::SocketAddr>() {
        return Some((sa.ip(), sa.port()));
    }
    peer_addr.parse::<IpAddr>().ok().map(|ip| (ip, listen_port))
}

/// Decide whether to trust an unknown peer.
pub fn trust_decision(
    db: &AppDb,
    state: &AppState,
    peer_id: &str,
    inbound: bool,
) -> anyhow::Result<bool> {
    let known: bool = db
        .conn
        .query_row(
            "SELECT 1 FROM peers WHERE device_id = ?1",
            [peer_id],
            |_| Ok(true),
        )
        .unwrap_or(false);
    if known {
        return Ok(true);
    }
    let join = state.join_target.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some((target_id, _)) = join {
        if target_id == peer_id {
            return Ok(true);
        }
    }

    // First-pairing auto-accept: a fresh install with no trusted peers trusts
    // the first device it exchanges keys with — but ONLY for INBOUND
    // connections (i.e. someone is joining *our* session). An outbound
    // connection is always gated by an explicit `join <code>`, which binds the
    // peer id to the code, so it can't be tricked into trusting a stranger.
    // This still means a host on open WiFi will trust whichever device
    // connects first; only run `new` on a network where you expect your
    // partner, or exchange codes both ways.
    let count: usize = db
        .conn
        .query_row("SELECT COUNT(*) FROM peers", [], |r| r.get(0))?;
    Ok(count == 0 && inbound)
}

/// Full session: plaintext handshake, trust, then encrypted sync.
/// True iff `device_id` equals blake3(`pubkey`) — i.e. the chat-code binding
/// holds. Used to reject peers that claim an identity they don't own the key
/// for (a claimed id must match the actual public key presented in the hello).
pub fn id_matches_key(device_id: &str, pubkey: &[u8]) -> bool {
    blake3::hash(pubkey).to_hex().to_string() == device_id
}

pub async fn session<S>(
    stream: S,
    state: Arc<AppState>,
    peer_addr: String,
    inbound: bool,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut r, mut w) = tokio::io::split(stream);
    let hello = PlainHello {
        device_id: state.id.device_id.clone(),
        pubkey: state.id.public.as_bytes().to_vec(),
        listen_port: crate::types::app_port(),
    };
    write_frame(&mut w, &bincode::serialize(&hello)?).await?;
    let buf = read_frame(&mut r).await?;
    let their: PlainHello = bincode::deserialize(&buf)?;
    let peer_pub = x25519_dalek::PublicKey::from(
        <[u8; 32]>::try_from(their.pubkey.as_slice()).map_err(|_| anyhow::anyhow!("bad key"))?,
    );

    // SECURITY: bind the claimed device_id to the actual public key. The chat
    // code is blake3(pubkey), so a peer's id MUST equal blake3(its real pubkey).
    // Without this an attacker could present a victim's device_id with their
    // own pubkey and get trusted under the victim's identity.
    if !id_matches_key(&their.device_id, peer_pub.as_bytes()) {
        state.db.lock().unwrap_or_else(|e| e.into_inner()).log_connection(
            Some(&their.device_id),
            "rejected: device_id does not match public key",
            crate::types::now(),
        )?;
        return Ok(());
    }

    let actual_id = their.device_id.clone();
    let trust = {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        trust_decision(&db, &state, &actual_id, inbound)?
    };
    if !trust {
        state.db.lock().unwrap_or_else(|e| e.into_inner()).log_connection(
            Some(&their.device_id),
            "rejected: untrusted",
            crate::types::now(),
        )?;
        return Ok(());
    }

    let key = state.id.session_key(&peer_pub);

    // Record the endpoint ONLY if it's already a trusted peer with a
    // matching device_id. A plain discovery beacon carries no authentication,
    // so we must not let an untrusted broadcaster hijack a trusted peer's
    // endpoint (would route our encrypted session to an attacker).
    if state
        .db
        .lock()
        .unwrap()
        .peers()
        .unwrap_or_default()
        .iter()
        .any(|p| p == &their.device_id)
    {
        let mut ep = state.endpoints.lock().unwrap_or_else(|e| e.into_inner());
        match parse_endpoint(&peer_addr, their.listen_port) {
            Some((ip, port)) => {
                ep.insert(their.device_id.clone(), (ip, port));
            }
            None => {
                // Never silently fall back to 0.0.0.0 — that would make
                // background_sync dial an invalid address. Skip + log instead.
                let _ = state.db.lock().unwrap_or_else(|e| e.into_inner()).log_connection(
                    Some(&their.device_id),
                    "endpoint not recorded: unparseable peer address",
                    crate::types::now(),
                );
            }
        }
    }

    // Persist trust (first time only).
    {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        let known: bool = db
            .conn
            .query_row("SELECT 1 FROM peers WHERE device_id = ?1", [their.device_id.as_str()], |_| Ok(true))
            .unwrap_or(false);
        if !known {
            crypto::trust_peer(&db, &their.device_id, &peer_pub, &key)?;
        }
    }

    let res = crate::sync::run_sync(&mut r, &mut w, &key, state.clone(), &their.device_id).await;
    let result = match &res {
        Ok(_) => "ok".to_string(),
        Err(e) => format!("error: {e}"),
    };
    state
        .db
        .lock()
        .unwrap()
        .log_connection(Some(&their.device_id), result.as_str(), crate::types::now())?;
    res
}

pub async fn listener(state: Arc<AppState>) -> anyhow::Result<()> {
    let port = crate::types::app_port();
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.map_err(|e| {
        anyhow::anyhow!("bind TCP 0.0.0.0:{port} failed: {e} (set TERMINAL_CHAT_PORT to run two peers on one host)")
    })?;
    loop {
        let (stream, addr) = listener.accept().await?;
        let st = state.clone();
        let peer = addr.ip().to_string();
        tokio::spawn(async move {
            let _ = session(stream, st, peer, true).await;
        });
    }
}

/// Outgoing connection (used by discovery / manual join).
pub async fn connect_to(state: Arc<AppState>, addr: String) -> anyhow::Result<()> {
    let stream = tokio::net::TcpStream::connect(&addr).await?;
    session(stream, state, addr, false).await
}

pub async fn discovery(state: Arc<AppState>) -> anyhow::Result<()> {
    use tokio::net::UdpSocket;
    let port = crate::types::app_port();
    let socket = UdpSocket::bind(("0.0.0.0", port)).await.map_err(|e| {
        anyhow::anyhow!("bind UDP 0.0.0.0:{port} failed: {e} (set TERMINAL_CHAT_PORT to run two peers on one host)")
    })?;
    socket.set_broadcast(true)?;
    let beacon = bincode::serialize(&DiscoveryBeacon {
        device_id: state.id.device_id.clone(),
        listen_port: port,
    })?;
    let mut buf = vec![0u8; 1024];
    let mut last_send = std::time::Instant::now() - std::time::Duration::from_secs(10);
    loop {
        let send = last_send.elapsed() > std::time::Duration::from_secs(3);
        tokio::select! {
            res = socket.recv_from(&mut buf) => {
                if let Ok((n, from)) = res {
                    if let Ok(b) = bincode::deserialize::<DiscoveryBeacon>(&buf[..n]) {
                        if b.device_id != state.id.device_id {
                            let mut ep = state.endpoints.lock().unwrap_or_else(|e| e.into_inner());
                            ep.insert(b.device_id, (from.ip(), b.listen_port));
                        }
                    }
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(200)), if send => {
                last_send = std::time::Instant::now();
                let _ = socket.send_to(&beacon, format!("255.255.255.255:{port}")).await;
            }
        }
    }
}

/// Periodic background sync: connect to every known/desired peer.
pub async fn background_sync(state: Arc<AppState>) -> anyhow::Result<()> {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        // Collect targets under a short-lived lock, then release before any
        // network/await work. Holding state.db across an await starves the UI
        // thread (which locks it every frame) and causes input lag.
        let targets: Vec<(DeviceId, String)> = {
            let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
            let peer_ids: Vec<String> = db.peers().unwrap_or_default();
            let endpoints = state.endpoints.lock().unwrap_or_else(|e| e.into_inner());
            let mut v: Vec<(DeviceId, String)> = peer_ids
                .into_iter()
                .filter_map(|p| {
                    endpoints.get(&p).map(|(ip, port)| (p, format!("{ip}:{port}")))
                })
                .collect();
            // also try join target if not yet trusted
            let jt = state.join_target.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some((id, _)) = jt {
                let trusted: bool = db
                    .conn
                    .query_row("SELECT 1 FROM peers WHERE device_id=?1", [id.as_str()], |_| Ok(true))
                    .unwrap_or(false);
                if !trusted {
                    if let Some((ip, port)) = endpoints.get(&id).cloned() {
                        v.push((id, format!("{ip}:{port}")));
                    }
                }
            }
            v
        };
        for (peer, addr) in targets {
            let already = state.active.lock().unwrap_or_else(|e| e.into_inner()).contains(&peer);
            if already {
                continue;
            }
            state.active.lock().unwrap_or_else(|e| e.into_inner()).insert(peer.clone());
            let st = state.clone();
            tokio::spawn(async move {
                let _ = connect_to(st.clone(), addr).await;
                st.active.lock().unwrap_or_else(|e| e.into_inner()).remove(&peer);
            });
        }
    }
}

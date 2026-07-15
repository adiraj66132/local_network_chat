use crate::engine;
use crate::net::AppState;
use crate::storage::AppDb;
use crate::types::{EventId, EventType, StoredEvent, Wire};
use crate::crypto;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Encrypted, incremental sync exchange. Symmetric: both sides send their event
/// id set, then the events the peer is missing, then acknowledgements.
/// ponytail: full id-set reconciliation; switch to a bloom/range filter if
/// history grows past a few thousand events.
pub async fn run_sync<R, W>(
    r: &mut R,
    w: &mut W,
    key: &[u8; 32],
    state: Arc<AppState>,
    peer_id: &str,
) -> anyhow::Result<()>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let my_ids: Vec<EventId> = {
        let db = state.db.lock().unwrap();
        db.all_event_ids()?
    };

    // 1. exchange encrypted Hello carrying our id set
    let hello = Wire::Hello {
        device_id: state.id.device_id.clone(),
        pubkey: vec![],
        listen_port: 0,
        event_ids: my_ids.clone(),
    };
    send_enc(w, key, &hello).await?;
    let their_hello: Wire = recv_enc(r, key).await?;
    let Wire::Hello { event_ids: peer_ids, .. } = their_hello else {
        anyhow::bail!("expected Hello");
    };

    // 2. send the events the peer is missing (id set diff)
    let to_send: Vec<EventId> = {
        let pset: std::collections::HashSet<_> = peer_ids.iter().collect();
        my_ids.iter().filter(|x| !pset.contains(x)).cloned().collect()
    };
    let events = {
        let db = state.db.lock().unwrap();
        db.events_missing(&to_send)?
    };
    send_enc(w, key, &Wire::Events { events: events.clone() }).await?;

    // 3. receive the peer's events, apply them, ack the new ones
    let incoming: Wire = recv_enc(r, key).await?;
    let ack_ids = match incoming {
        Wire::Events { events } => {
            let db = state.db.lock().unwrap();
            let mut ack = Vec::new();
            for ev in &events {
                if engine::apply_remote(&db, ev)? {
                    ack.push(ev.event_id.clone());
                }
                if let EventType::MessageCreated { message_id, .. } = &ev.event {
                    if ev.author_id == state.id.device_id {
                        engine::mark_acknowledged(&db, message_id, peer_id)?;
                    }
                }
            }
            ack
        }
        _ => anyhow::bail!("expected Events"),
    };
    send_enc(w, key, &Wire::Ack { event_ids: ack_ids }).await?;

    // 4. receive ack for the events we sent
    let ack: Wire = recv_enc(r, key).await?;
    if let Wire::Ack { event_ids } = ack {
        let db = state.db.lock().unwrap();
        for id in &event_ids {
            if let Some(ev) = load_event(&db, id)? {
                if let EventType::MessageCreated { message_id, .. } = &ev.event {
                    if ev.author_id == state.id.device_id {
                        engine::mark_acknowledged(&db, message_id, peer_id)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn load_event(db: &AppDb, id: &str) -> anyhow::Result<Option<StoredEvent>> {
    let data: Option<Vec<u8>> = db
        .conn
        .query_row("SELECT data FROM events WHERE event_id=?1", [id], |r| r.get(0))
        .ok();
    Ok(data.and_then(|d| bincode::deserialize(&d).ok()))
}

async fn send_enc<W: AsyncWriteExt + Unpin>(w: &mut W, key: &[u8; 32], wire: &Wire) -> anyhow::Result<()> {
    let payload = bincode::serialize(wire)?;
    let packet = crypto::encrypt(key, &payload);
    crate::net::write_frame(w, &packet).await?;
    Ok(())
}

async fn recv_enc<R: AsyncReadExt + Unpin>(r: &mut R, key: &[u8; 32]) -> anyhow::Result<Wire> {
    let packet = crate::net::read_frame(r).await?;
    let payload = crypto::decrypt(key, &packet)?;
    let wire: Wire = bincode::deserialize(&payload)?;
    Ok(wire)
}

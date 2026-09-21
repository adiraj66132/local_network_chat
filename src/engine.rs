use crate::crypto::Identity;
use crate::storage::AppDb;
use crate::types::{
    DeliveryState, EventType, MessageId, MessageView, StoredEvent, DELETE_TTL_SECS, event_id,
    now,
};
use rusqlite::params;
use std::collections::HashMap;

/// Locally author a new message and queue it for every trusted peer.
pub fn send_message(db: &AppDb, id: &Identity, body: &str) -> anyhow::Result<MessageId> {
    let body = body.trim().to_string();
    anyhow::ensure!(!body.is_empty(), "empty message");
    let message_id = blake3::hash(
        format!("{}{}{}{}", id.device_id, body, now(), rand::random::<u64>()).as_bytes(),
    )
    .to_hex()
    .to_string();
    let created_at = now();
    let ev = EventType::MessageCreated {
        message_id: message_id.clone(),
        author_id: id.device_id.clone(),
        body,
        created_at,
    };
    let stored = StoredEvent {
        event_id: event_id(&ev),
        author_id: id.device_id.clone(),
        event: ev,
        created_at,
    };
    db.store_event(&stored)?;
    for peer in db.peers()? {
        db.upsert_delivery(&message_id, &peer, DeliveryState::Queued.as_str(), now())?;
    }
    Ok(message_id)
}

pub fn edit_message(db: &AppDb, id: &Identity, message_id: &str, body: &str) -> anyhow::Result<()> {
    let body = body.trim().to_string();
    anyhow::ensure!(!body.is_empty(), "empty message");
    let edited_at = now();
    let ev = EventType::MessageEdited {
        message_id: message_id.to_string(),
        body,
        edited_at,
    };
    let stored = StoredEvent {
        event_id: event_id(&ev),
        author_id: id.device_id.clone(),
        event: ev,
        created_at: edited_at,
    };
    db.store_event(&stored)?;
    Ok(())
}

/// Phase 4: two-phase deletion. Requesting starts a pending, expiring request.
pub fn request_delete(db: &AppDb, id: &Identity, message_id: &str) -> anyhow::Result<()> {
    let created_at = now();
    let ev = EventType::DeleteRequested {
        message_id: message_id.to_string(),
        requester: id.device_id.clone(),
        created_at,
    };
    let stored = StoredEvent {
        event_id: event_id(&ev),
        author_id: id.device_id.clone(),
        event: ev,
        created_at,
    };
    db.store_event(&stored)?;
    db.conn.execute(
        "INSERT OR REPLACE INTO deletion_requests (message_id, requester, state, expires_at, created_at)
         VALUES (?1,?2,'pending',?3,?4)",
        params![message_id, id.device_id, created_at + DELETE_TTL_SECS, created_at],
    )?;
    Ok(())
}

/// Approve a peer's deletion request. Approval from the other party commits
/// the deletion, which we record as a MessageDeleted event.
pub fn approve_delete(db: &AppDb, id: &Identity, message_id: &str) -> anyhow::Result<()> {
    let at = now();
    let approve = EventType::DeleteApproved {
        message_id: message_id.to_string(),
        approver: id.device_id.clone(),
        at,
    };
    commit_delete(db, id, message_id, at, Some(approve))?;
    Ok(())
}

pub fn reject_delete(db: &AppDb, id: &Identity, message_id: &str) -> anyhow::Result<()> {
    let at = now();
    let ev = EventType::DeleteRejected {
        message_id: message_id.to_string(),
        rejecter: id.device_id.clone(),
        at,
    };
    let stored = StoredEvent {
        event_id: event_id(&ev),
        author_id: id.device_id.clone(),
        event: ev,
        created_at: at,
    };
    db.store_event(&stored)?;
    db.conn.execute(
        "UPDATE deletion_requests SET state='rejected' WHERE message_id=?1",
        params![message_id],
    )?;
    Ok(())
}

/// Emit the DeleteApproved (if pending) and the committing MessageDeleted event.
fn commit_delete(
    db: &AppDb,
    id: &Identity,
    message_id: &str,
    at: i64,
    approve: Option<EventType>,
) -> anyhow::Result<()> {
    if let Some(ev) = approve {
        let stored = StoredEvent {
            event_id: event_id(&ev),
            author_id: id.device_id.clone(),
            event: ev,
            created_at: at,
        };
        db.store_event(&stored)?;
    }
    let deleted = EventType::MessageDeleted {
        message_id: message_id.to_string(),
        at,
    };
    let stored = StoredEvent {
        event_id: event_id(&deleted),
        author_id: id.device_id.clone(),
        event: deleted,
        created_at: at,
    };
    db.store_event(&stored)?;
    db.conn.execute(
        "UPDATE deletion_requests SET state='committed' WHERE message_id=?1",
        params![message_id],
    )?;
    Ok(())
}

/// Apply an event received from a peer. Returns true if it was new.
pub fn apply_remote(db: &AppDb, ev: &StoredEvent) -> anyhow::Result<bool> {
    let is_new = db.store_event(ev)?;
    if is_new {
        // If this is a message authored by the peer, record that we received it.
        if let EventType::MessageCreated { message_id, author_id, .. } = &ev.event {
            db.conn.execute(
                "INSERT OR IGNORE INTO delivery_receipts (message_id, peer_id, received_at) VALUES (?1,?2,?3)",
                params![message_id, author_id, now()],
            )?;
        }
    }
    Ok(is_new)
}

/// Reconstruct the visible conversation by replaying all events in a
/// deterministic order. This is the single source of truth for the UI.
pub fn replay(db: &AppDb) -> anyhow::Result<Vec<MessageView>> {
    let events = db.load_events()?;
    let mut msgs: HashMap<MessageId, MessageView> = HashMap::new();
    // deletion bookkeeping per message
    let mut req: HashMap<MessageId, (String, i64)> = HashMap::new(); // requester, created_at
    let mut approved: HashMap<MessageId, Vec<String>> = HashMap::new();
    let mut rejected: HashMap<MessageId, Vec<String>> = HashMap::new();
    let mut deleted: std::collections::HashSet<MessageId> = std::collections::HashSet::new();

    for se in &events {
        match &se.event {
            EventType::MessageCreated { message_id, author_id, body, created_at } => {
                msgs.entry(message_id.clone()).or_insert(MessageView {
                    message_id: message_id.clone(),
                    author_id: author_id.clone(),
                    body: body.clone(),
                    created_at: *created_at,
                    edited_at: None,
                    deleted: false,
                    delete_pending: false,
                });
            }
            EventType::MessageEdited { message_id, body, edited_at } => {
                if let Some(m) = msgs.get_mut(message_id) {
                    if !m.deleted && edited_at > &m.edited_at.unwrap_or(m.created_at) {
                        m.body = body.clone();
                        m.edited_at = Some(*edited_at);
                    }
                }
            }
            EventType::DeleteRequested { message_id, requester, created_at } => {
                req.insert(message_id.clone(), (requester.clone(), *created_at));
            }
            EventType::DeleteApproved { message_id, approver, .. } => {
                approved.entry(message_id.clone()).or_default().push(approver.clone());
            }
            EventType::DeleteRejected { message_id, rejecter, .. } => {
                rejected.entry(message_id.clone()).or_default().push(rejecter.clone());
            }
            EventType::MessageDeleted { message_id, .. } => {
                deleted.insert(message_id.clone());
            }
        }
    }

    let now_ts = now();
    for (mid, m) in msgs.iter_mut() {
        let committed = deleted.contains(mid)
            || match req.get(mid) {
                Some((requester, created)) => {
                    let expired = now_ts - created > DELETE_TTL_SECS;
                    approved
                        .get(mid)
                        .map(|a| a.iter().any(|p| p != requester))
                        .unwrap_or(false)
                        && !expired
                }
                None => false,
            };
        m.deleted = committed;
        let pending = req.contains_key(mid)
            && !committed
            && !rejected.contains_key(mid)
            && req.get(mid)
                .map(|(_, c)| now_ts - c <= DELETE_TTL_SECS)
                .unwrap_or(false);
        m.delete_pending = pending;
    }

    let mut out: Vec<MessageView> = msgs.into_values().collect();
    out.sort_by_key(|m| (m.created_at, m.message_id.clone()));
    Ok(out)
}

/// Outbox summary for the UI: which messages are still waiting on which peers.
pub fn pending_summary(
    db: &AppDb,
) -> anyhow::Result<Vec<(MessageId, String, String)>> {
    let mut s = db.conn.prepare(
        "SELECT message_id, peer_id, state FROM pending_deliveries ORDER BY updated_at",
    )?;
    let rows = s.query_map([], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn trusted_peers(db: &AppDb) -> anyhow::Result<Vec<String>> {
    Ok(db.peers()?)
}

/// Convenience for marking a peer's delivery of a message as acknowledged.
pub fn mark_acknowledged(db: &AppDb, message_id: &str, peer_id: &str) -> anyhow::Result<()> {
    db.upsert_delivery(message_id, peer_id, DeliveryState::Acknowledged.as_str(), now())?;
    Ok(())
}

/// Wipe the conversation history (events + pending deliveries). Peer trust and
/// identity keys are untouched — only the message log is cleared.
pub fn clear_history(db: &AppDb) -> anyhow::Result<()> {
    db.clear_history()?;
    Ok(())
}

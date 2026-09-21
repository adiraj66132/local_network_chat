use serde::{Deserialize, Serialize};

pub type DeviceId = String;
pub type EventId = String;
pub type MessageId = String;

pub const DEFAULT_PORT: u16 = 7742;
pub const DELETE_TTL_SECS: i64 = 15 * 60;

/// TCP/UDP port. Override with `TERMINAL_CHAT_PORT` to run two peers
/// on one host (each with its own `XDG_DATA_HOME`).
pub fn app_port() -> u16 {
    std::env::var("TERMINAL_CHAT_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_PORT)
}

/// Canonical, content-addressed event. The `event_id` is derived from the
/// payload so every peer computes the same id and deduplication is trivial.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum EventType {
    MessageCreated {
        message_id: MessageId,
        author_id: DeviceId,
        body: String,
        created_at: i64,
    },
    MessageEdited {
        message_id: MessageId,
        body: String,
        edited_at: i64,
    },
    DeleteRequested {
        message_id: MessageId,
        requester: DeviceId,
        created_at: i64,
    },
    DeleteApproved {
        message_id: MessageId,
        approver: DeviceId,
        at: i64,
    },
    DeleteRejected {
        message_id: MessageId,
        rejecter: DeviceId,
        at: i64,
    },
    MessageDeleted {
        message_id: MessageId,
        at: i64,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct StoredEvent {
    pub event_id: EventId,
    pub author_id: DeviceId,
    pub event: EventType,
    pub created_at: i64,
}

/// Deterministic id: hash of the canonical payload. Same content => same id
/// on every machine, which is what makes sync idempotent.
pub fn event_id(ev: &EventType) -> EventId {
    let bytes = bincode::serialize(ev).expect("serialize event");
    blake3::hash(&bytes).to_hex().to_string()
}

/// Wire frames exchanged after the encrypted channel is established.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Wire {
    Hello {
        device_id: DeviceId,
        pubkey: Vec<u8>,
        listen_port: u16,
        event_ids: Vec<EventId>,
    },
    Events {
        events: Vec<StoredEvent>,
    },
    Ack {
        event_ids: Vec<EventId>,
    },
    Bye,
}

/// Reconstructed, user-visible message derived by replaying events.
#[derive(Clone, Debug)]
pub struct MessageView {
    pub message_id: MessageId,
    pub author_id: DeviceId,
    pub body: String,
    pub created_at: i64,
    pub edited_at: Option<i64>,
    pub deleted: bool,
    pub delete_pending: bool,
}

/// Per-peer delivery state for a message. Only `Queued` (set when a message is
/// authored) and `Acknowledged` (set when a peer confirms receipt) are currently
/// produced; kept minimal to avoid an unfinished state machine.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DeliveryState {
    Queued,
    Acknowledged,
}

impl DeliveryState {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeliveryState::Queued => "Queued",
            DeliveryState::Acknowledged => "Acknowledged",
        }
    }
}

pub fn now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

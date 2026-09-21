mod crypto;
mod engine;
mod net;
mod storage;
mod sync;
mod types;
mod ui;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn db_path() -> PathBuf {
    let base = std::env::var("XDG_DATA_HOME")
        .or_else(|_| std::env::var("HOME").map(|h| format!("{h}/.local/share")))
        .unwrap_or_else(|_| ".".into());
    let mut dir = PathBuf::from(base);
    dir.push("terminal_chat");
    std::fs::create_dir_all(&dir).ok();
    dir.push("terminal_chat.sqlite3");
    dir
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_ref).unwrap_or("open");
    let db = Arc::new(Mutex::new(storage::AppDb::open(&db_path())?));
    let id = Arc::new(crypto::ensure_identity(&db.lock().unwrap())?);

    let join_target = Arc::new(Mutex::new(None));
    let endpoints = Arc::new(Mutex::new(HashMap::<String, (std::net::IpAddr, u16)>::new()));
    let active = Arc::new(Mutex::new(HashSet::<String>::new()));

    match cmd {
        "new" => {
            println!("Session created. The chat code is shown in the terminal UI header.");
        }
        "join" => {
            let code = args.get(2).cloned().unwrap_or_default();
            anyhow::ensure!(!code.is_empty(), "usage: join <code> [ip:port]");
            let pubkey = crypto::decode_pubkey(&code)?;
            let device_id = blake3::hash(pubkey.as_bytes()).to_hex().to_string();
            *join_target.lock().unwrap() = Some((device_id.clone(), pubkey.as_bytes().to_vec()));
            if let Some(addr) = args.get(3) {
                if let Ok(s) = addr.parse::<std::net::SocketAddr>() {
                    endpoints
                        .lock()
                        .unwrap()
                        .insert(device_id.clone(), (s.ip(), s.port()));
                }
            }
            println!("Joining session...");
        }
        _ => {}
    }

    let state = Arc::new(net::AppState {
        db,
        id,
        endpoints,
        join_target,
        active,
    });

    tokio::spawn({
        let s = state.clone();
        async move {
            if let Err(e) = net::listener(s).await {
                eprintln!("listener: {e}");
            }
        }
    });
    tokio::spawn({
        let s = state.clone();
        async move {
            if let Err(e) = net::discovery(s).await {
                eprintln!("discovery: {e}");
            }
        }
    });
    tokio::spawn({
        let s = state.clone();
        async move {
            if let Err(e) = net::background_sync(s).await {
                eprintln!("background_sync: {e}");
            }
        }
    });

    let ui_state = state.clone();
    tokio::task::spawn_blocking(move || ui::run(ui_state)).await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::crypto;
    use crate::engine;
    use crate::net::{parse_endpoint, session, trust_decision, AppState, id_matches_key};
    use crate::storage::AppDb;
    use crate::types::MessageView;
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_db() -> AppDb {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tc_test_{n}_{}.sqlite3", rand::random::<u64>()));
        AppDb::open(&p).unwrap()
    }

    fn make_state(join: Option<(String, Vec<u8>)>) -> Arc<AppState> {
        let db = temp_db();
        let id = Arc::new(crypto::ensure_identity(&db).unwrap());
        Arc::new(AppState {
            db: Arc::new(Mutex::new(db)),
            id,
            endpoints: Arc::new(Mutex::new(HashMap::new())),
            join_target: Arc::new(Mutex::new(join)),
            active: Arc::new(Mutex::new(HashSet::new())),
        })
    }

    async fn sync_once(a: Arc<AppState>, b: Arc<AppState>) {
        let (ca, cb) = tokio::io::duplex(8192);
        let ra = session(ca, a, "a".into(), true);
        let rb = session(cb, b, "b".into(), false);
        let (x, y) = tokio::join!(ra, rb);
        x.unwrap();
        y.unwrap();
    }

    fn replay(s: &Arc<AppState>) -> Vec<MessageView> {
        let db = s.db.lock().unwrap();
        engine::replay(&db).unwrap()
    }

    #[tokio::test]
    async fn pairing_and_message_sync() {
        let alice = make_state(None);
        let bob_pub = {
            let db = alice.db.lock().unwrap();
            let id = crypto::ensure_identity(&db).unwrap();
            id.public.as_bytes().to_vec()
        };
        // bob trusts alice via join target (alice's device id derived from her pubkey)
        let alice_id = {
            let db = alice.db.lock().unwrap();
            crypto::Identity::load(&db).unwrap().device_id
        };
        let bob = make_state(Some((alice_id, bob_pub.clone())));

        sync_once(alice.clone(), bob.clone()).await;

        // both should now trust each other
        assert_eq!(alice.db.lock().unwrap().peers().unwrap().len(), 1);
        assert_eq!(bob.db.lock().unwrap().peers().unwrap().len(), 1);

        // bob sends a message
        {
            let db = bob.db.lock().unwrap();
            engine::send_message(&db, &bob.id, "hello alice").unwrap();
        }
        sync_once(alice.clone(), bob.clone()).await;

        let a_msgs = replay(&alice);
        assert!(a_msgs.iter().any(|m| m.body == "hello alice"));
        let b_msgs = replay(&bob);
        assert!(b_msgs.iter().any(|m| m.body == "hello alice"));
    }

    #[tokio::test]
    async fn two_phase_delete_converges() {
        let alice = make_state(None);
        let bob_pub = {
            let db = alice.db.lock().unwrap();
            crypto::ensure_identity(&db).unwrap().public.as_bytes().to_vec()
        };
        let alice_id = {
            let db = alice.db.lock().unwrap();
            crypto::Identity::load(&db).unwrap().device_id
        };
        let bob = make_state(Some((alice_id, bob_pub)));

        sync_once(alice.clone(), bob.clone()).await;

        let mid = {
            let db = bob.db.lock().unwrap();
            engine::send_message(&db, &bob.id, "delete me").unwrap()
        };
        sync_once(alice.clone(), bob.clone()).await;
        assert!(replay(&alice).iter().any(|m| m.message_id == mid && !m.deleted));

        // bob requests deletion, alice approves
        {
            let db = bob.db.lock().unwrap();
            engine::request_delete(&db, &bob.id, &mid).unwrap();
        }
        sync_once(alice.clone(), bob.clone()).await;
        {
            let db = alice.db.lock().unwrap();
            engine::approve_delete(&db, &alice.id, &mid).unwrap();
        }
        sync_once(alice.clone(), bob.clone()).await;

        assert!(replay(&alice).iter().all(|m| m.message_id != mid || m.deleted));
        assert!(replay(&bob).iter().all(|m| m.message_id != mid || m.deleted));
    }

    #[test]
    fn chat_code_roundtrip() {
        let db = temp_db();
        let id = crypto::ensure_identity(&db).unwrap();
        let code = crypto::chat_code(&id);
        let back = crypto::decode_pubkey(&code).unwrap();
        assert_eq!(back.as_bytes(), id.public.as_bytes());
    }

    #[test]
    fn id_key_binding_rejects_mismatch() {
        // A peer claiming a device_id that doesn't hash from its real pubkey
        // must be rejected (prevents identity spoofing).
        let db = temp_db();
        let id = crypto::ensure_identity(&db).unwrap();
        let real_id = id.device_id.clone();
        let wrong_id = format!("{real_id}x"); // not blake3(pubkey)
        assert!(id_matches_key(&real_id, id.public.as_bytes()));
        assert!(!id_matches_key(&wrong_id, id.public.as_bytes()));
    }

    #[test]
    fn outbound_without_join_target_rejects_stranger() {
        // An outbound connection (we dialled someone) with no trusted peers and
        // no join code must NOT auto-trust — otherwise an attacker who learns
        // our address could become our peer.
        let s = make_state(None);
        let db = s.db.lock().unwrap();
        // unknown peer, not inbound, no join target -> reject
        let decision = trust_decision(&db, &s, "some_random_id", false).unwrap();
        assert!(!decision);
        // inbound first-pairing still allowed (someone joining our session)
        let inbound = trust_decision(&db, &s, "some_random_id", true).unwrap();
        assert!(inbound);
    }

    #[test]
    fn join_target_gates_outbound_trust() {
        // With a join code set, an outbound connection to the matching id is
        // trusted; a different id is not.
        let db = temp_db();
        let id = crypto::ensure_identity(&db).unwrap();
        let peer_pub = id.public.as_bytes().to_vec();
        let peer_id = id.device_id.clone();
        let s = make_state(Some((peer_id.clone(), peer_pub)));
        let db = s.db.lock().unwrap();
        assert!(trust_decision(&db, &s, &peer_id, false).unwrap());
        assert!(!trust_decision(&db, &s, "other_id", false).unwrap());
    }

    #[test]
    fn clear_history_wipes_messages_keeps_identity() {
        let db = temp_db();
        let id = crypto::ensure_identity(&db).unwrap();
        engine::send_message(&db, &id, "one").unwrap();
        engine::send_message(&db, &id, "two").unwrap();
        assert_eq!(engine::replay(&db).unwrap().len(), 2);
        engine::clear_history(&db).unwrap();
        assert_eq!(engine::replay(&db).unwrap().len(), 0);
        // identity keys preserved across clear
        assert!(crypto::ensure_identity(&db).is_ok());
    }

    #[test]
    fn duplicate_body_same_second_yields_two_messages() {
        let db = temp_db();
        let id = crypto::ensure_identity(&db).unwrap();
        let a = engine::send_message(&db, &id, "same").unwrap();
        let b = engine::send_message(&db, &id, "same").unwrap();
        assert_ne!(a, b);
        assert_eq!(engine::replay(&db).unwrap().len(), 2);
    }

    #[test]
    fn parse_endpoint_handles_ip_port_and_bare_ip() {
        // outbound session passes "ip:port", inbound passes bare ip
        let (ip, port) = parse_endpoint("127.0.0.1:7742", 9999).unwrap();
        assert_eq!(ip.to_string(), "127.0.0.1");
        assert_eq!(port, 7742);
        let (ip2, port2) = parse_endpoint("192.168.1.5", 7742).unwrap();
        assert_eq!(ip2.to_string(), "192.168.1.5");
        assert_eq!(port2, 7742);
    }

    #[test]
    fn handle_input_reports_bad_index_instead_of_silently_succeeding() {
        let s = make_state(None);
        // no messages yet -> index 1 invalid, must return Some(error)
        assert!(crate::ui::handle_input("me", &s, ":d 1").is_some());
        assert!(crate::ui::handle_input("me", &s, ":d xyz").is_some());
        assert!(crate::ui::handle_input("me", &s, ":bogus 1").is_some());
    }

    #[test]
    fn app_port_defaults_and_overrides() {
        // default when unset/invalid; override via env
        std::env::remove_var("TERMINAL_CHAT_PORT");
        assert_eq!(crate::types::app_port(), crate::types::DEFAULT_PORT);
        std::env::set_var("TERMINAL_CHAT_PORT", "9999");
        assert_eq!(crate::types::app_port(), 9999);
        std::env::set_var("TERMINAL_CHAT_PORT", "bad");
        assert_eq!(crate::types::app_port(), crate::types::DEFAULT_PORT);
        std::env::remove_var("TERMINAL_CHAT_PORT");
    }
}


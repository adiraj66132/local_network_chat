use crate::storage::AppDb;
use crate::types::{DeviceId, now};
use anyhow::Result;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use rusqlite::params;
use x25519_dalek::{PublicKey, StaticSecret};

pub struct Identity {
    pub device_id: DeviceId,
    pub secret: StaticSecret,
    pub public: PublicKey,
}

impl Identity {
    pub fn load(db: &AppDb) -> Result<Self> {
        let row: (String, Vec<u8>, Vec<u8>) = db.conn.query_row(
            "SELECT device_id, public_key, secret_key FROM device_identity WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let secret = StaticSecret::from(<[u8; 32]>::try_from(row.2.as_slice())?);
        let public = PublicKey::from(<[u8; 32]>::try_from(row.1.as_slice())?);
        Ok(Self { device_id: row.0, secret, public })
    }

    /// Symmetric session key derived from an ECDH shared secret.
    pub fn session_key(&self, peer_public: &PublicKey) -> [u8; 32] {
        let shared = self.secret.diffie_hellman(peer_public);
        *blake3::hash(shared.as_bytes()).as_bytes()
    }
}

pub fn ensure_identity(db: &AppDb) -> Result<Identity> {
    let exists: bool = db
        .conn
        .query_row("SELECT 1 FROM device_identity WHERE id = 1", [], |_| Ok(true))
        .unwrap_or(false);
    if !exists {
        let secret = StaticSecret::random_from_rng(rand::thread_rng());
        let public = PublicKey::from(&secret);
        let device_id = blake3::hash(public.as_bytes()).to_hex().to_string();
        db.conn.execute(
            "INSERT INTO device_identity (id, device_id, public_key, secret_key, created_at)
             VALUES (1, ?1, ?2, ?3, ?4)",
            params![device_id, public.as_bytes().to_vec(), secret.to_bytes().to_vec(), now()],
        )?;
    }
    Identity::load(db)
}

/// Chat code = uppercase hex of the public key, grouped in 4-char blocks, with
/// a 4-char checksum suffix. Human-shareable; decodes back to the public key.
pub fn chat_code(id: &Identity) -> String {
    let bytes = id.public.as_bytes();
    let mut out = hex_groups(bytes, 4);
    let h = blake3::hash(bytes);
    let checksum = &h.as_bytes()[0..2];
    out.push(' ');
    out.push_str(&hex_groups(checksum, 4));
    out
}

pub fn decode_pubkey(code: &str) -> Result<PublicKey> {
    let cleaned: String = code.split_whitespace().collect();
    // last 4 chars are the checksum, the rest is the key
    let (key_hex, check_hex) = cleaned.split_at(cleaned.len().saturating_sub(4));
    let key_bytes = hex_decode(key_hex)?;
    let check_bytes = hex_decode(check_hex)?;
    anyhow::ensure!(key_bytes.len() == 32, "invalid public key length");
    let h = blake3::hash(&key_bytes);
    let expected = &h.as_bytes()[0..2];
    anyhow::ensure!(expected == check_bytes.as_slice(), "checksum mismatch");
    Ok(PublicKey::from(<[u8; 32]>::try_from(key_bytes.as_slice())?))
}

pub fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .expect("encrypt");
    let mut out = nonce_bytes.to_vec();
    out.extend_from_slice(&ct);
    out
}

pub fn decrypt(key: &[u8; 32], packet: &[u8]) -> Result<Vec<u8>> {
    anyhow::ensure!(packet.len() > 12, "packet too short");
    let (nonce, ct) = packet.split_at(12);
    let cipher = ChaCha20Poly1305::new(key.into());
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce), ct)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    Ok(pt)
}

/// Record a peer we trust, persisting the derived session key.
pub fn trust_peer(db: &AppDb, device_id: &str, public: &PublicKey, key: &[u8; 32]) -> Result<()> {
    db.conn.execute(
        "INSERT OR REPLACE INTO peers (device_id, public_key, shared_key, trusted_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![device_id, public.as_bytes().to_vec(), key.to_vec(), now()],
    )?;
    Ok(())
}

fn hex_groups(bytes: &[u8], width: usize) -> String {
    let mut s = String::new();
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && i % width == 0 {
            s.push(' ');
        }
        s.push_str(&format!("{:02X}", b));
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    anyhow::ensure!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|_| anyhow::anyhow!("invalid hex byte: {}", &s[i..i + 2]))
        })
        .collect()
}

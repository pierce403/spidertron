use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use spidertron_store::ProjectStore;

const META_NODE_KEY: &str = "node_ed25519_secret_hex";

#[derive(Debug, Clone)]
pub struct NodeIdentity {
    pub node_id: String,
    pub public_key_hex: String,
    signing_key: SigningKey,
}

impl NodeIdentity {
    pub fn load_or_create(store: &dyn ProjectStore) -> Result<Self, String> {
        if let Ok(Some(hex_key)) = store.get_meta(META_NODE_KEY) {
            if let Ok(raw) = hex::decode(hex_key.trim()) {
                if raw.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&raw);
                    let signing_key = SigningKey::from_bytes(&arr);
                    return Ok(Self::from_signing_key(signing_key));
                }
            }
        }

        let signing_key = SigningKey::generate(&mut OsRng);
        store
            .set_meta(META_NODE_KEY, &hex::encode(signing_key.to_bytes()))
            .map_err(|e| e.to_string())?;
        Ok(Self::from_signing_key(signing_key))
    }

    fn from_signing_key(signing_key: SigningKey) -> Self {
        let verifying: VerifyingKey = signing_key.verifying_key();
        let pub_hex = hex::encode(verifying.to_bytes());
        let short = &pub_hex[..16];
        Self {
            node_id: format!("ed25519:{short}"),
            public_key_hex: pub_hex,
            signing_key,
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

/// Phase 2 seam exposed by `spidertrond` status so future libp2p crawl/peering,
/// `nweb` sync, and Ethereum/`scantoken` modules plug in cleanly without changing API shapes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerLayerStatus {
    pub mode: String,
    pub libp2p_enabled: bool,
    pub manual_peers_count: usize,
    pub scantoken_enabled: bool,
}

impl Default for PeerLayerStatus {
    fn default() -> Self {
        Self {
            mode: "local_only".into(),
            libp2p_enabled: false,
            manual_peers_count: 0,
            scantoken_enabled: false,
        }
    }
}

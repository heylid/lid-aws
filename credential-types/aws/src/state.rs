//! The type's `state`: opaque to the host, sealed with the secrets (at most 64 KiB).

use serde::{Deserialize, Serialize};

pub const MAX_STATE: usize = 64 * 1024;

/// Temporary keys: from STS `AssumeRole` or IAM Identity Center's role credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    /// Seconds since the epoch.
    pub expires_at: u64,
}

/// IAM Identity Center's OIDC client and tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sso {
    pub client_id: String,
    pub client_secret: String,
    pub client_expires_at: u64,
    pub access_token: String,
    pub access_token_expires_at: u64,
    pub refresh_token: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub v: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<Session>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso: Option<Sso>,
}

impl State {
    pub fn decode(bytes: &[u8]) -> Result<State, &'static str> {
        if bytes.is_empty() {
            return Ok(State {
                v: 1,
                ..State::default()
            });
        }
        if bytes.len() > MAX_STATE {
            return Err("the credential's state is too large");
        }
        let s: State = serde_json::from_slice(bytes).map_err(|_| "the credential's state is unreadable")?;
        if s.v != 1 {
            return Err("the credential's state has an unknown version");
        }
        Ok(s)
    }

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let b = serde_json::to_vec(self).map_err(|_| "the credential's state can't be written")?;
        if b.len() > MAX_STATE {
            return Err("the credential's state is too large");
        }
        Ok(b)
    }
}

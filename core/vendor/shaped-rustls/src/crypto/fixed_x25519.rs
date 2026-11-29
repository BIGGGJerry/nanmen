use alloc::boxed::Box;
use core::fmt;

use x25519_dalek::{PublicKey, StaticSecret};

use crate::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use crate::{Error, NamedGroup};

/// X25519 key exchange with caller-supplied private key material.
///
/// This exists for REALITY/uTLS-style handshakes where the ClientHello key
/// share must be known before the handshake so the authentication key can be
/// derived. It is only compiled for ring-backed builds; aws-lc-rs has its own
/// native fixed-key path.
pub(crate) struct FixedX25519KeyExchange {
    secret: StaticSecret,
    public: [u8; 32],
    group: NamedGroup,
}

impl FixedX25519KeyExchange {
    pub(crate) fn new(
        group: &'static dyn SupportedKxGroup,
        private_key: &[u8; 32],
    ) -> Self {
        let secret = StaticSecret::from(*private_key);
        let public = PublicKey::from(&secret).to_bytes();
        Self {
            secret,
            public,
            group: group.name(),
        }
    }
}

impl fmt::Debug for FixedX25519KeyExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedX25519KeyExchange")
            .field("group", &self.group)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl ActiveKeyExchange for FixedX25519KeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer: [u8; 32] = peer_pub_key.try_into().map_err(|_| {
            Error::General("fixed X25519 peer public key was not 32 bytes".into())
        })?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(Error::General(
                "fixed X25519 peer public key was non-contributory".into(),
            ));
        }
        Ok(SharedSecret::from(&shared.as_bytes()[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

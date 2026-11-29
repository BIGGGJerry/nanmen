//! Pure-Rust X25519MLKEM768 key exchange for REALITY ClientHello shaping.
//!
//! REALITY servers require an `X25519MLKEM768` key share to be present before
//! they will authenticate a ClientHello. The normal ring provider has no
//! ML-KEM implementation, so this module supplies a hybrid group built from
//! RustCrypto's `ml-kem` and `x25519-dalek`. The ClientHello itself always
//! uses a caller-supplied X25519 private key, matching REALITY's
//! `AuthKey = ECDH(server_pub, client_priv)` calculation.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use ml_kem::kem::{Ciphertext, Decapsulate, Kem, KeyExport};
use ml_kem::{EncapsulationKey, MlKem768};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use crate::{Error, NamedGroup};

/// ML-KEM-768 ciphertext length (server key share component).
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
/// ML-KEM-768 encapsulation key length (client key share component).
const MLKEM768_ENCAP_LEN: usize = 1184;
const X25519_LEN: usize = 32;

/// X25519MLKEM768 with a fixed X25519 component.
pub(crate) struct FixedX25519MlKem768KeyExchange {
    x25519: StaticSecret,
    mlkem_dk: ml_kem::DecapsulationKey<MlKem768>,
    public: Vec<u8>,
    group: NamedGroup,
}

impl FixedX25519MlKem768KeyExchange {
    pub(crate) fn new(private_key: &[u8; X25519_LEN]) -> Result<Self, Error> {
        let (mlkem_dk, mlkem_ek): (
            ml_kem::DecapsulationKey<MlKem768>,
            EncapsulationKey<MlKem768>,
        ) = MlKem768::generate_keypair();
        let mlkem_public = mlkem_ek.to_bytes();
        let mlkem_public = mlkem_public.as_slice();
        if mlkem_public.len() != MLKEM768_ENCAP_LEN {
            return Err(Error::General(
                "ML-KEM-768 encapsulation key has unexpected length".into(),
            ));
        }

        let x25519 = StaticSecret::from(*private_key);
        let x25519_public = PublicKey::from(&x25519).to_bytes();
        let mut public = Vec::with_capacity(MLKEM768_ENCAP_LEN + X25519_LEN);
        // X25519MLKEM768 wire order is ML-KEM first, X25519 second.
        public.extend_from_slice(mlkem_public);
        public.extend_from_slice(&x25519_public);

        Ok(Self {
            x25519,
            mlkem_dk,
            public,
            group: NamedGroup::X25519MLKEM768,
        })
    }
}

impl fmt::Debug for FixedX25519MlKem768KeyExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedX25519MlKem768KeyExchange")
            .field("group", &self.group)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl ActiveKeyExchange for FixedX25519MlKem768KeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != MLKEM768_CIPHERTEXT_LEN + X25519_LEN {
            return Err(Error::General(
                "X25519MLKEM768 server key share has unexpected length".into(),
            ));
        }
        let (mlkem_ct, x25519_peer) = peer_pub_key.split_at(MLKEM768_CIPHERTEXT_LEN);
        let mlkem_ct = Ciphertext::<MlKem768>::try_from(mlkem_ct)
            .map_err(|_| Error::General("invalid ML-KEM-768 ciphertext".into()))?;
        let mlkem_shared = self.mlkem_dk.decapsulate(&mlkem_ct);

        let peer: [u8; X25519_LEN] = x25519_peer
            .try_into()
            .map_err(|_| Error::General("invalid X25519 peer key".into()))?;
        let x25519_shared = self.x25519.diffie_hellman(&PublicKey::from(peer));
        if !x25519_shared.was_contributory() {
            return Err(Error::General(
                "X25519MLKEM768 peer key was non-contributory".into(),
            ));
        }

        let mut secret = Vec::with_capacity(32 + X25519_LEN);
        secret.extend_from_slice(mlkem_shared.as_slice());
        secret.extend_from_slice(x25519_shared.as_bytes());
        Ok(SharedSecret::from(&secret[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

/// The X25519MLKEM768 group advertised by the ring-backed provider.
pub struct X25519MlKem768Group;

impl fmt::Debug for X25519MlKem768Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519MlKem768Group").finish()
    }
}

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Err(Error::General(
            "X25519MLKEM768 is only available through the fixed X25519 key share path".into(),
        ))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// X25519MLKEM768 group with a fixed-X25519-only implementation.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768Group;

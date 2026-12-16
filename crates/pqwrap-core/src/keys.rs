use ml_dsa::{Keypair, MlDsa65, SigningKey, VerifyingKey};
use ml_kem::kem::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::{OsRng, RngCore};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CoreError, Result};

/// Fixed-size secret byte buffer that is automatically scrubbed on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize>(pub [u8; N]);

impl<const N: usize> SecretBytes<N> {
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

/// Legacy classical keypair (RSA-2048 OAEP-SHA256) used to simulate and unwrap brownfield objects.
pub struct LegacyRsaKeyPair {
    pub private_key: RsaPrivateKey,
    pub public_key: RsaPublicKey,
}

impl LegacyRsaKeyPair {
    pub fn generate() -> Result<Self> {
        let mut rng = OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, 2048)
            .map_err(|e| CoreError::LegacyUnwrapFailed(e.to_string()))?;
        let public_key = RsaPublicKey::from(&private_key);
        Ok(Self {
            private_key,
            public_key,
        })
    }

    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>> {
        let doc = self
            .private_key
            .to_pkcs8_der()
            .map_err(|e| CoreError::LegacyUnwrapFailed(e.to_string()))?;
        Ok(doc.as_bytes().to_vec())
    }

    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let private_key = RsaPrivateKey::from_pkcs8_der(der)
            .map_err(|e| CoreError::LegacyUnwrapFailed(e.to_string()))?;
        let public_key = RsaPublicKey::from(&private_key);
        Ok(Self {
            private_key,
            public_key,
        })
    }

    pub fn wrap_dek(&self, dek: &[u8; 32]) -> Result<Vec<u8>> {
        let mut rng = OsRng;
        let padding = Oaep::new::<Sha256>();
        self.public_key
            .encrypt(&mut rng, padding, dek)
            .map_err(|e| CoreError::LegacyUnwrapFailed(e.to_string()))
    }

    pub fn unwrap_dek(&self, wrapped: &[u8]) -> Result<SecretBytes<32>> {
        let padding = Oaep::new::<Sha256>();
        let mut plain = self
            .private_key
            .decrypt(padding, wrapped)
            .map_err(|e| CoreError::LegacyUnwrapFailed(e.to_string()))?;
        if plain.len() != 32 {
            plain.zeroize();
            return Err(CoreError::LegacyUnwrapFailed(format!(
                "expected 32-byte DEK, got {}",
                plain.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&plain);
        plain.zeroize();
        Ok(SecretBytes(out))
    }
}

/// Post-Quantum Hybrid KEM Keypair (`X25519 + ML-KEM-768`).
pub struct HybridKemKeyPair {
    pub x25519_sk: X25519StaticSecret,
    pub x25519_pk: X25519PublicKey,
    pub mlkem_dk: DecapsulationKey<MlKem768Params>,
    pub mlkem_ek: EncapsulationKey<MlKem768Params>,
}

impl HybridKemKeyPair {
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let x25519_sk = X25519StaticSecret::random_from_rng(&mut rng);
        let x25519_pk = X25519PublicKey::from(&x25519_sk);
        let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut rng);
        Self {
            x25519_sk,
            x25519_pk,
            mlkem_dk,
            mlkem_ek,
        }
    }

    pub fn to_mlkem_dk_bytes(&self) -> Vec<u8> {
        self.mlkem_dk.as_bytes().as_slice().to_vec()
    }

    pub fn from_persisted(x25519_seed: [u8; 32], mlkem_dk_bytes: &[u8]) -> Result<Self> {
        let x25519_sk = X25519StaticSecret::from(x25519_seed);
        let x25519_pk = X25519PublicKey::from(&x25519_sk);
        let enc = Encoded::<DecapsulationKey<MlKem768Params>>::try_from(mlkem_dk_bytes)
            .map_err(|_| CoreError::MlKemFailed)?;
        let mlkem_dk = DecapsulationKey::<MlKem768Params>::from_bytes(&enc);
        let mlkem_ek = mlkem_dk.encapsulation_key().clone();
        Ok(Self {
            x25519_sk,
            x25519_pk,
            mlkem_dk,
            mlkem_ek,
        })
    }

    pub fn public_keys(&self) -> HybridKemPublicKey {
        HybridKemPublicKey {
            x25519_pk: self.x25519_pk,
            mlkem_ek: self.mlkem_ek.clone(),
        }
    }
}

/// Public portion of the Hybrid KEM keypair.
#[derive(Clone)]
pub struct HybridKemPublicKey {
    pub x25519_pk: X25519PublicKey,
    pub mlkem_ek: EncapsulationKey<MlKem768Params>,
}

/// Post-Quantum Digital Signature Keypair (`ML-DSA-65`, FIPS 204).
pub struct SigningKeyPair {
    pub sk: SigningKey<MlDsa65>,
    pub vk: VerifyingKey<MlDsa65>,
}

impl SigningKeyPair {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let sk = SigningKey::<MlDsa65>::from_seed(&seed.into());
        let vk = sk.verifying_key();
        Self { sk, vk }
    }
}

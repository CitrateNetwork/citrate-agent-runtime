//! L9-WP18 part 4: capsule dual signatures (E15.8, profile P-RELEASE of
//! ADR-2026-11-27-nist-crypto-profile).
//!
//! A capsule keeps its classical `SIGNATURES/publisher.sig` (Ed25519 over
//! `SHA-256(content_hash)`, RFC §4.4) so runtimes that predate this module still
//! load it, and gains `SIGNATURES/publisher.dual`: a citrate-pqc dual signature
//! (Ed25519 + ML-DSA-65, FIPS 204) by the same tier publisher over
//!
//! ```text
//! msg = "citrate-agent-runtime/capsule/v1" || 0x00 || SHA-256(content_hash_str)
//! ```
//!
//! The PQ half signs `msg` with ctx `citrate-pqc/dual-sig/v1`; the dual's Ed25519 half
//! signs `DUAL_CONTEXT || 0x00 || alg || msg`. Neither can be confused with the
//! classical payload (exactly 32 bytes), so one Ed25519 publisher key serves both.
//!
//! Policy (no "either" path):
//! - no PQ key pinned for the tier: the classical signature alone decides (this is how
//!   a runtime without a pinned key loads the first dual-signed fleet);
//! - PQ key pinned: the classical signature AND the dual signature must both verify
//!   (`DualPolicy::RequireBoth`); a missing, malformed or invalid dual signature is
//!   refused with "pq signature required".
//!
//! Encoding of `publisher.dual` (v1, exact length, no trailing bytes):
//! `0x01 || alg (u8) || ed25519 (64) || pq signature (alg.signature_len())`.
//!
//! Verification only. Signing (`citrate-pqc` feature `sign`) never links into the
//! runtime; release tooling passes a signer closure to
//! [`crate::capsule::pack::pack_dual`].

use std::collections::BTreeMap;

use citrate_pqc::sig::{verify_dual, DualPolicy, DualSignature, PqSigAlg};
use sha2::{Digest, Sha256};

use crate::capsule::manifest::SigningTier;
use crate::capsule::tiers::{PublicKeyRegistry, StaticKeyRegistry};
use crate::error::AgentError;

/// File name of the dual signature under `SIGNATURES/`.
pub const CAPSULE_DUAL_SIG_FILE: &str = "publisher.dual";

/// Domain of the signed capsule message (frozen; a v2 is a new string).
pub const CAPSULE_DUAL_DOMAIN: &[u8] = b"citrate-agent-runtime/capsule/v1";

/// Format version byte of the `publisher.dual` encoding.
pub const DUAL_FORMAT_V1: u8 = 0x01;

/// The PQ algorithm a pinned capsule publisher key uses (P-RELEASE).
pub const CAPSULE_PQ_ALG: PqSigAlg = PqSigAlg::MlDsa65;

const ED25519_SIG_LEN: usize = 64;
const HEADER_LEN: usize = 2;

/// The message both halves of the dual signature cover.
pub fn message(content_hash: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(CAPSULE_DUAL_DOMAIN.len() + 1 + 32);
    m.extend_from_slice(CAPSULE_DUAL_DOMAIN);
    m.push(0x00);
    m.extend_from_slice(&Sha256::digest(content_hash.as_bytes()));
    m
}

/// Encode a dual signature as the v1 `publisher.dual` bytes.
pub fn encode(sig: &DualSignature) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + ED25519_SIG_LEN + sig.pq.len());
    out.push(DUAL_FORMAT_V1);
    out.push(sig.pq_alg as u8);
    out.extend_from_slice(&sig.classical_ed25519);
    out.extend_from_slice(&sig.pq);
    out
}

/// Decode v1 `publisher.dual` bytes. Refuses an unknown version or algorithm and any
/// length other than the exact one for the algorithm.
pub fn decode(bytes: &[u8]) -> Result<DualSignature, AgentError> {
    let bad =
        |why: &str| AgentError::CapsuleSignatureInvalid(format!("pq signature required: {why}"));
    let (&version, rest) = bytes.split_first().ok_or_else(|| bad("empty"))?;
    if version != DUAL_FORMAT_V1 {
        return Err(bad("unknown dual signature format"));
    }
    let (&alg, rest) = rest.split_first().ok_or_else(|| bad("truncated"))?;
    let pq_alg = PqSigAlg::try_from(alg).map_err(|_| bad("unknown pq algorithm"))?;
    if rest.len() != ED25519_SIG_LEN + pq_alg.signature_len() {
        return Err(bad("wrong length"));
    }
    let (ed, pq) = rest.split_at(ED25519_SIG_LEN);
    let mut classical_ed25519 = [0u8; ED25519_SIG_LEN];
    classical_ed25519.copy_from_slice(ed);
    Ok(DualSignature {
        classical_ed25519,
        pq_alg,
        pq: pq.to_vec(),
    })
}

/// Enforce the dual-signature policy for `tier`. Call AFTER the classical
/// `publisher.sig` check: this adds the PQ requirement, it never replaces it.
pub fn verify_pinned(
    content_hash: &str,
    signatures: &BTreeMap<String, Vec<u8>>,
    tier: SigningTier,
    registry: &dyn PublicKeyRegistry,
) -> Result<(), AgentError> {
    let Some(pq_pk) = registry.pq_publisher_key_for(tier) else {
        return Ok(());
    };
    let ed_pk = registry.publisher_key_for(tier).ok_or_else(|| {
        AgentError::CapsuleSigningTierMismatch(format!(
            "a PQ key is pinned for tier {tier:?} but no publisher key is"
        ))
    })?;
    let bytes = signatures.get(CAPSULE_DUAL_SIG_FILE).ok_or_else(|| {
        AgentError::CapsuleSignatureInvalid(format!(
            "pq signature required: SIGNATURES/{CAPSULE_DUAL_SIG_FILE} missing"
        ))
    })?;
    let sig = decode(bytes)?;
    if sig.pq_alg != CAPSULE_PQ_ALG {
        return Err(AgentError::CapsuleSignatureInvalid(
            "pq signature required: wrong pq algorithm for the pinned key".to_string(),
        ));
    }
    verify_dual(
        DualPolicy::RequireBoth,
        &message(content_hash),
        &sig,
        ed_pk,
        Some(pq_pk),
    )
    .map_err(|e| {
        AgentError::CapsuleSignatureInvalid(format!(
            "pq signature required: dual signature does not verify under tier {tier:?} keys ({e:?})"
        ))
    })
}

/// A registry with classical publisher keys and, per tier, an optional pinned
/// ML-DSA-65 publisher key. A pinned PQ key turns on `RequireBoth` for that tier.
pub struct DualKeyRegistry {
    pub classical: StaticKeyRegistry,
    pub bundled_pq: Option<Vec<u8>>,
    pub managed_pq: Option<Vec<u8>>,
}

impl PublicKeyRegistry for DualKeyRegistry {
    fn publisher_key_for(&self, tier: SigningTier) -> Option<&[u8; 32]> {
        self.classical.publisher_key_for(tier)
    }

    fn pq_publisher_key_for(&self, tier: SigningTier) -> Option<&[u8]> {
        match tier {
            SigningTier::Bundled => self.bundled_pq.as_deref(),
            SigningTier::Managed => self.managed_pq.as_deref(),
            SigningTier::Workspace => None,
        }
    }
}

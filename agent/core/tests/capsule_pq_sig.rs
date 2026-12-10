//! L9-WP18 part 4: capsule dual signatures (Ed25519 + ML-DSA-65, profile P-RELEASE).
//!
//! A capsule keeps its classical `SIGNATURES/publisher.sig` (so older runtimes still
//! load it) and gains `SIGNATURES/publisher.dual`: a citrate-pqc dual signature over
//! `"citrate-agent-runtime/capsule/v1" || 0x00 || SHA-256(content_hash)`. Once the
//! registry pins a PQ publisher key for a tier, BOTH must verify; before the pin the
//! classical signature alone decides (the first PQ-signed fleet still loads on a
//! runtime that pins nothing). Test keys only: production keys come from the owner's
//! ceremony.

use std::collections::BTreeMap;

use citrate_agent_core::capsule::pack::{pack, pack_dual, CapsuleSource};
use citrate_agent_core::capsule::pq_sig::{
    self, decode, encode, DualKeyRegistry, CAPSULE_DUAL_SIG_FILE,
};
use citrate_agent_core::capsule::tiers::StaticKeyRegistry;
use citrate_agent_core::capsule::Capsule;
use citrate_agent_core::error::AgentError;
use citrate_pqc::sig::{sign_dual, DualSignature, PqSigAlg, PqSigningKey};
use ed25519_dalek::SigningKey;
use rand_core::OsRng;

const MANIFEST: &str = r#"
[capsule]
name = "pq-sig-test"
version = "0.1.0"
content_hash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

[capability]
network = "none"
filesystem = []
chain_calls = []
subagent_spawn = false

[data_class]
reads = []
writes = []
emits = []

[risk]
tier = "low"
required_roles = []
break_glass_eligible = false

[overlay]
certified = []
not_certified = []

[procedure]
gates = []

[provenance]
publisher = "did:citrate:agent:0xab12"
build_reproducible = true
agentile_sprint = "test"
tla_spec = ""

[signing]
tier = "bundled"
"#;

fn source() -> CapsuleSource {
    CapsuleSource {
        manifest_toml: MANIFEST.to_string(),
        wit: b"package test:capsule@0.1.0;\nworld root {\n}\n".to_vec(),
        wasm: b"\x00asm\x01\x00\x00\x00".to_vec(),
        procedure: b"# pq sig test procedure".to_vec(),
        gherkin: BTreeMap::new(),
        specs: BTreeMap::new(),
    }
}

const ED_SEED: [u8; 32] = [0xab; 32];

struct Keys {
    ed: SigningKey,
    ed_pk: [u8; 32],
    pq: PqSigningKey,
    pq_pk: Vec<u8>,
}

fn keys() -> Keys {
    let ed = SigningKey::from_bytes(&ED_SEED);
    let ed_pk = ed.verifying_key().to_bytes();
    let (pq, pq_pk) = PqSigningKey::generate(PqSigAlg::MlDsa65, &mut OsRng).expect("pq key");
    Keys {
        ed,
        ed_pk,
        pq,
        pq_pk,
    }
}

fn dual_signer(k: &Keys) -> impl Fn(&[u8]) -> Result<DualSignature, AgentError> + '_ {
    move |msg: &[u8]| {
        sign_dual(&ED_SEED, &k.pq, msg, &mut OsRng)
            .map_err(|e| AgentError::Capsule(format!("test signer: {e:?}")))
    }
}

fn pinned(k: &Keys) -> DualKeyRegistry {
    DualKeyRegistry {
        classical: StaticKeyRegistry {
            bundled: Some(k.ed_pk),
            managed: None,
        },
        bundled_pq: Some(k.pq_pk.clone()),
        managed_pq: None,
    }
}

fn unpinned(k: &Keys) -> DualKeyRegistry {
    DualKeyRegistry {
        classical: StaticKeyRegistry {
            bundled: Some(k.ed_pk),
            managed: None,
        },
        bundled_pq: None,
        managed_pq: None,
    }
}

/// Rewrite one archive entry (or drop it with `None`) and re-pack the tar.zst as-is.
fn with_entry(cps: &[u8], path: &str, bytes: Option<Vec<u8>>) -> Vec<u8> {
    let raw = zstd::decode_all(cps).expect("zstd");
    let mut ar = tar::Archive::new(&raw[..]);
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for e in ar.entries().expect("entries") {
        let mut e = e.expect("entry");
        let p = e.path().expect("path").to_string_lossy().into_owned();
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut e, &mut b).expect("read");
        entries.push((p, b));
    }
    entries.retain(|(p, _)| p != path);
    if let Some(b) = bytes {
        entries.push((path.to_string(), b));
    }
    entries.sort();
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for (p, b) in &entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(b.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(0);
            h.set_cksum();
            builder
                .append_data(&mut h, p, b.as_slice())
                .expect("append");
        }
        builder.finish().expect("finish");
    }
    zstd::encode_all(&tar_buf[..], 3).expect("zstd encode")
}

fn dual_path() -> String {
    format!("SIGNATURES/{CAPSULE_DUAL_SIG_FILE}")
}

fn read_dual(cps: &[u8]) -> Vec<u8> {
    let raw = zstd::decode_all(cps).expect("zstd");
    let mut ar = tar::Archive::new(&raw[..]);
    for e in ar.entries().expect("entries") {
        let mut e = e.expect("entry");
        if e.path().expect("path").to_string_lossy() == dual_path() {
            let mut b = Vec::new();
            std::io::Read::read_to_end(&mut e, &mut b).expect("read");
            return b;
        }
    }
    panic!("no dual signature in the archive");
}

fn is_pq_refusal(e: &AgentError) -> bool {
    matches!(e, AgentError::CapsuleSignatureInvalid(m) if m.contains("pq signature"))
}

#[test]
fn both_required() {
    let k = keys();
    let cps = pack_dual(&source(), &k.ed, &dual_signer(&k)).expect("pack dual");
    Capsule::from_archive_verified(&cps[..], &pinned(&k)).expect("both halves verify");
}

#[test]
fn ed25519_only_refused_after_pin() {
    let k = keys();
    let classical = pack(&source(), &k.ed).expect("pack classical");
    let err = Capsule::from_archive_verified(&classical[..], &pinned(&k))
        .expect_err("a classical-only capsule is refused once a PQ key is pinned");
    assert!(
        is_pq_refusal(&err),
        "reason names the missing pq signature: {err}"
    );
}

#[test]
fn classical_only_before_pin() {
    // Before the ceremony pins a PQ key, the classical signature alone decides, for
    // capsules with and without the dual signature.
    let k = keys();
    let classical = pack(&source(), &k.ed).expect("pack classical");
    Capsule::from_archive_verified(&classical[..], &unpinned(&k)).expect("classical loads");
    let dual = pack_dual(&source(), &k.ed, &dual_signer(&k)).expect("pack dual");
    Capsule::from_archive_verified(&dual[..], &unpinned(&k)).expect("dual loads unpinned");
}

#[test]
fn bad_pq_refused() {
    let k = keys();
    let cps = pack_dual(&source(), &k.ed, &dual_signer(&k)).expect("pack dual");
    let good = read_dual(&cps);
    let sig = decode(&good).expect("decode");

    // Flip one byte of the PQ half.
    let mut flipped = sig.clone();
    flipped.pq[100] ^= 0x01;
    let bad = with_entry(&cps, &dual_path(), Some(encode(&flipped)));
    let err = Capsule::from_archive_verified(&bad[..], &pinned(&k)).expect_err("bad pq");
    assert!(is_pq_refusal(&err), "{err}");

    // Flip one byte of the dual's Ed25519 half.
    let mut ed_bad = sig.clone();
    ed_bad.classical_ed25519[0] ^= 0x01;
    let bad = with_entry(&cps, &dual_path(), Some(encode(&ed_bad)));
    assert!(Capsule::from_archive_verified(&bad[..], &pinned(&k)).is_err());

    // Malformed encodings: empty, truncated, trailing byte, unknown version, unknown alg.
    let mut trailing = good.clone();
    trailing.push(0);
    let mut version = good.clone();
    version[0] = 0x02;
    let mut alg = good.clone();
    alg[1] = 0x7f;
    for bytes in [
        Vec::new(),
        good[..good.len() - 1].to_vec(),
        trailing,
        version,
        alg,
    ] {
        let bad = with_entry(&cps, &dual_path(), Some(bytes));
        assert!(
            Capsule::from_archive_verified(&bad[..], &pinned(&k)).is_err(),
            "a malformed dual signature is refused"
        );
    }
}

#[test]
fn another_publishers_pq_key_is_refused() {
    let k = keys();
    let other = keys();
    let cps = pack_dual(&source(), &k.ed, &dual_signer(&other)).expect("pack dual");
    let err = Capsule::from_archive_verified(&cps[..], &pinned(&k)).expect_err("other pq key");
    assert!(is_pq_refusal(&err), "{err}");
}

#[test]
fn an_slh_dsa_signature_is_refused_where_ml_dsa_is_pinned() {
    let k = keys();
    let (slh, _slh_pk) =
        PqSigningKey::generate(PqSigAlg::SlhDsaSha2_128s, &mut OsRng).expect("slh key");
    let signer = |msg: &[u8]| {
        sign_dual(&ED_SEED, &slh, msg, &mut OsRng)
            .map_err(|e| AgentError::Capsule(format!("{e:?}")))
    };
    let cps = pack_dual(&source(), &k.ed, &signer).expect("pack dual");
    assert!(Capsule::from_archive_verified(&cps[..], &pinned(&k)).is_err());
}

#[test]
fn a_dual_signature_is_bound_to_its_content_hash() {
    // A valid dual signature from one capsule, moved onto another capsule by the same
    // publisher, is refused.
    let k = keys();
    let a = pack_dual(&source(), &k.ed, &dual_signer(&k)).expect("pack a");
    let mut other = source();
    other.procedure = b"# a different procedure".to_vec();
    let b = pack_dual(&other, &k.ed, &dual_signer(&k)).expect("pack b");
    let moved = with_entry(&b, &dual_path(), Some(read_dual(&a)));
    let err = Capsule::from_archive_verified(&moved[..], &pinned(&k)).expect_err("moved");
    assert!(is_pq_refusal(&err) || matches!(err, AgentError::CapsuleSignatureInvalid(_)));
}

#[test]
fn the_signed_message_is_domain_separated_and_frozen() {
    let h = "sha256:".to_string() + &"ab".repeat(32);
    let m = pq_sig::message(&h);
    assert!(m.starts_with(b"citrate-agent-runtime/capsule/v1\x00"));
    assert_eq!(m.len(), b"citrate-agent-runtime/capsule/v1".len() + 1 + 32);
    // Golden: SHA-256 of the literal content_hash string.
    assert_eq!(
        hex::encode(&m[m.len() - 32..]),
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(h.as_bytes()))
    );
}

#[test]
fn the_encoding_is_exact_length_and_round_trips() {
    let k = keys();
    let sig = sign_dual(&ED_SEED, &k.pq, b"m", &mut OsRng).expect("sign");
    let bytes = encode(&sig);
    assert_eq!(bytes.len(), 1 + 1 + 64 + PqSigAlg::MlDsa65.signature_len());
    assert_eq!(bytes[0], 0x01, "format version");
    assert_eq!(bytes[1], PqSigAlg::MlDsa65 as u8);
    assert_eq!(decode(&bytes).expect("decode"), sig);
}

/// Replaces `the_bundled_tier_pins_no_pq_key_before_the_ceremony`. The soak key sitting
/// (2026-12-10, `ceremony_kind` soak) minted the bundled-tier ML-DSA-65 publisher key. Source:
/// `release.capsule_mldsa_pub` of the sitting's outputs file (POST-import sha256
/// baeb62b99b77c92d78b72b88ea59296efe4f9664bd98d937ef21bcc4159c81af). The shipped registry
/// pins exactly that key (SHA-256 of its 1952 bytes) for the bundled tier and none for the
/// managed tier, so every bundled capsule needs its dual signature (`RequireBoth`).
///
/// CAPSULE-PQ: the classical half is pinned too. No staging Ed25519 seed exists in 1Password,
/// so the lead minted a new capsule Ed25519 key sitting-style on 2026-12-10 (1Password
/// citrate-soak item `soak-capsule-ed25519`, public key
/// 49c62bf0c22791c79ab950d4ea6921b3124b72490820830f971c9a2194b926a6). The registry pins exactly
/// that key (SHA-256 of its 32 bytes) for the bundled tier.
#[test]
fn the_bundled_tier_pins_the_soak_sitting_capsule_key() {
    let ed = citrate_agent_core::capsule::bundled_key::BUNDLED_PUBLISHER_KEY;
    assert_eq!(
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(ed)),
        "be8644ad45cd42cfaaa2334965ce43549b5a004ba535b242fcaa2b83c89b38f9"
    );
    let r = citrate_agent_core::capsule::bundled_key::dual_registry();
    assert_eq!(r.classical.bundled, Some(ed));
    let pq = r.bundled_pq.as_deref().expect("bundled-tier PQ key pinned");
    assert_eq!(pq.len(), PqSigAlg::MlDsa65.public_key_len());
    assert_eq!(
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(pq)),
        "4e0a4d7f33559aa6fe412bb352abbde13261000371b78e1de2ce41919c2f7710"
    );
    assert!(r.managed_pq.is_none());
}

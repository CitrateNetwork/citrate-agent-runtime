//! CAPSULE-PQ (L9-WP18): the test fleet. Unit tests only (`#[cfg(test)]`).
//!
//! Once `bundled_key::BUNDLED_PUBLISHER_PQ_KEY` pins a ceremony key, the in-tree `.cps`
//! archives verify only after the owner re-signs them with that key's seed
//! (`scripts/repack-capsule-fleet.sh`). The dispatch behaviour tests (tampering, a foreign
//! signer, a classical-only archive, sandbox plans, the allowlist) must not wait on that
//! owner step, and no production seed may ever sit in the repo.
//!
//! So they run on this fixture:
//! - keys made for this test process alone (a random Ed25519 seed and a random ML-DSA-65
//!   key), never written anywhere;
//! - the shipped archives re-signed by those keys with the release tool's layout
//!   (`publisher.sig` and `publisher.dual`, [`pack_dual`]). Bodies, manifests and content
//!   hashes are unchanged, so the compiled-in allowlist admits them exactly as it admits
//!   the shipped archives;
//! - a registry that pins both throwaway keys for the bundled tier, so every load runs the
//!   full `DualPolicy::RequireBoth` path, the same code the production loader runs.
//!
//! Whether the shipped archives themselves verify under the compiled-in keys is checked by
//! one gate test, `dispatch::tests::shipped_fleet_loads_verified_no_override`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use citrate_pqc::sig::{sign_dual, PqSigAlg, PqSigningKey};
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};

use crate::capsule::archive::{self, ArchiveContents};
use crate::capsule::pack::{pack, pack_dual, CapsuleSource};
use crate::capsule::pq_sig::DualKeyRegistry;
use crate::capsule::tiers::StaticKeyRegistry;
use crate::error::AgentError;

struct Keys {
    ed_seed: [u8; 32],
    ed_pk: [u8; 32],
    pq: PqSigningKey,
    pq_pk: Vec<u8>,
}

/// The throwaway keys, made once per test process from the OS CSPRNG.
fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut ed_seed = [0u8; 32];
        OsRng.fill_bytes(&mut ed_seed);
        let ed_pk = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
        let (pq, pq_pk) =
            PqSigningKey::generate(PqSigAlg::MlDsa65, &mut OsRng).expect("throwaway ML-DSA-65 key");
        Keys {
            ed_seed,
            ed_pk,
            pq,
            pq_pk,
        }
    })
}

/// The registry the test fleet verifies under: the throwaway Ed25519 key and the throwaway
/// ML-DSA-65 key, both pinned for the bundled tier.
pub(crate) fn registry() -> DualKeyRegistry {
    let k = keys();
    DualKeyRegistry {
        classical: StaticKeyRegistry {
            bundled: Some(k.ed_pk),
            managed: None,
        },
        bundled_pq: Some(k.pq_pk.clone()),
        managed_pq: None,
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("agent/core sits two levels under the repo root")
        .to_path_buf()
}

/// `test-fixtures/capsules/` (signed test capsules that are not part of the shipped fleet).
pub(crate) fn fixtures_root() -> PathBuf {
    repo_root().join("test-fixtures").join("capsules")
}

/// The pack inputs of an archive's contents (the manifest keeps its content_hash line; the
/// packer recomputes the same hash).
pub(crate) fn source_of(contents: &ArchiveContents) -> CapsuleSource {
    CapsuleSource {
        manifest_toml: String::from_utf8(contents.manifest.clone()).expect("manifest is UTF-8"),
        wit: contents.wit.clone(),
        wasm: contents.wasm.clone(),
        procedure: contents.procedure.clone(),
        gherkin: contents.gherkin.clone(),
        specs: contents.specs.clone(),
    }
}

/// Both signatures by the throwaway keys, laid out as the release tool writes them.
pub(crate) fn sign_like_release(source: &CapsuleSource) -> Vec<u8> {
    let k = keys();
    let signer = |msg: &[u8]| {
        sign_dual(&k.ed_seed, &k.pq, msg, &mut OsRng)
            .map_err(|e| AgentError::Capsule(format!("test fleet signer: {e:?}")))
    };
    pack_dual(source, &SigningKey::from_bytes(&k.ed_seed), &signer).expect("test fleet pack")
}

/// The classical `publisher.sig` alone, by the throwaway Ed25519 key (no `publisher.dual`).
pub(crate) fn sign_classical_only(source: &CapsuleSource) -> Vec<u8> {
    pack(source, &SigningKey::from_bytes(&keys().ed_seed)).expect("classical pack")
}

/// The archive at `cps_path` re-signed by the throwaway keys. Cached per process.
pub(crate) fn resigned(cps_path: &Path) -> Vec<u8> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, Vec<u8>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(hit) = cache.lock().expect("cache lock").get(cps_path) {
        return hit.clone();
    }
    let bytes = std::fs::read(cps_path).expect("read the in-tree .cps");
    let contents = archive::read_archive(&bytes[..]).expect("the in-tree .cps reads");
    let out = sign_like_release(&source_of(&contents));
    cache
        .lock()
        .expect("cache lock")
        .insert(cps_path.to_path_buf(), out.clone());
    out
}

/// A copy of the fleet under `root`: for every `<name>/` that holds `<name>.cps`, its
/// `manifest.toml`, `capsule.wasm` and the archive re-signed by the throwaway keys.
/// `only` limits the copy to those names.
pub(crate) fn fleet_copy(root: &Path, only: Option<&[&str]>) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().expect("tempdir");
    for entry in std::fs::read_dir(root).expect("read the fleet dir") {
        let src = entry.expect("fleet dir entry").path();
        if !src.is_dir() {
            continue;
        }
        let name = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if only.is_some_and(|names| !names.contains(&name.as_str())) {
            continue;
        }
        let cps = src.join(format!("{name}.cps"));
        if !cps.is_file() {
            continue;
        }
        let dst = tmp.path().join(&name);
        std::fs::create_dir_all(&dst).expect("mkdir");
        for f in ["manifest.toml", "capsule.wasm"] {
            if src.join(f).is_file() {
                std::fs::copy(src.join(f), dst.join(f)).expect("copy");
            }
        }
        std::fs::write(dst.join(format!("{name}.cps")), resigned(&cps)).expect("write .cps");
    }
    tmp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsule::Capsule;

    fn shipped(name: &str) -> PathBuf {
        repo_root()
            .join("capsules")
            .join(name)
            .join(format!("{name}.cps"))
    }

    /// The re-signed archive keeps the shipped manifest and content hash byte for byte, so the
    /// allowlist treats the test fleet exactly like the shipped fleet.
    #[test]
    fn the_test_fleet_keeps_the_shipped_content_hashes() {
        for name in ["hello", "echo-chain", "anchor-session"] {
            let original = archive::read_archive(&std::fs::read(shipped(name)).expect("read")[..])
                .expect("shipped reads");
            let again = archive::read_archive(&resigned(&shipped(name))[..]).expect("reads");
            assert_eq!(again.manifest, original.manifest, "{name}: manifest");
            assert_eq!(
                archive::compute_content_hash(&again),
                archive::compute_content_hash(&original),
                "{name}: content hash"
            );
            assert_eq!(again.wasm, original.wasm, "{name}: body");
        }
    }

    /// The test fleet verifies under its own registry (both keys pinned) and under no other:
    /// not under the compiled-in keys, and not with the PQ key swapped.
    #[test]
    fn the_test_fleet_verifies_only_under_the_throwaway_keys() {
        let cps = resigned(&shipped("hello"));
        Capsule::from_archive_verified(&cps[..], &registry()).expect("verifies");
        assert!(Capsule::from_archive_verified(
            &cps[..],
            &crate::capsule::bundled_key::dual_registry()
        )
        .is_err());
        let (_, other_pk) =
            PqSigningKey::generate(PqSigAlg::MlDsa65, &mut OsRng).expect("other key");
        let mut swapped = registry();
        swapped.bundled_pq = Some(other_pk);
        assert!(Capsule::from_archive_verified(&cps[..], &swapped).is_err());
    }
}

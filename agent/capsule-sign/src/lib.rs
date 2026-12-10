//! L9-WP18 part 3b: the release tool behind `cit-capsule-sign`.
//!
//! - [`create_pq_seed_file`]: the key ceremony's ML-DSA-65 key. A fresh CSPRNG seed (the 32-byte
//!   FIPS 204 xi) is written raw to a NEW owner-only file (never overwritten); the public key is
//!   returned for `capsule::bundled_key::BUNDLED_PUBLISHER_PQ_KEY`.
//! - [`load_pq_seed_file`]: loads that seed back (a regular, owner-only, 32-byte, non-zero file;
//!   not a symlink), checking the mode on the open handle.
//! - [`pack_fleet_dual`]: packs every capsule under a directory with BOTH the classical
//!   `publisher.sig` and the dual `publisher.dual` (`pack::pack_dual`), then re-verifies each
//!   staged `.cps` under the Ed25519 key and the PQ key that will be pinned, so a wrong seed or
//!   key stops the run before any archive is written.
//!
//! Signing code lives only in this crate (citrate-pqc `sign`); the runtime links `sig` (verify).
//! Seeds are held in `Zeroizing` buffers and never printed.

use std::io::Read;
use std::path::Path;

use citrate_agent_core::capsule::pack::{pack_dual, CapsuleSource};
use citrate_agent_core::capsule::pq_sig::DualKeyRegistry;
use citrate_agent_core::capsule::tiers::StaticKeyRegistry;
use citrate_agent_core::capsule::Capsule;
use citrate_agent_core::error::AgentError;
use citrate_pqc::sig::{sign_dual, PqSigAlg, PqSigningKey};
use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use zeroize::Zeroizing;

/// The env var naming the PQ seed FILE (the path, never the seed).
pub const PQ_SEED_FILE_ENV: &str = "CITRATE_CAPSULE_PQ_SEED_FILE";

const PQ_ALG: PqSigAlg = PqSigAlg::MlDsa65;
const PQ_SEED_LEN: usize = 32;

/// Make a new ML-DSA-65 key and write its seed to `path`, which must not exist (created
/// owner-only). Returns the public key.
pub fn create_pq_seed_file(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Write;
    owner_only_platform()?;
    let (key, pk) =
        PqSigningKey::generate(PQ_ALG, &mut OsRng).map_err(|e| format!("keygen: {e:?}"))?;
    let seed = key.export_seed();
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| {
        format!(
            "the seed file cannot be created (never overwritten): {}",
            e.kind()
        )
    })?;
    if let Err(e) = f.write_all(&seed).and_then(|_| f.sync_all()) {
        // A partial seed file would block a retry (and load refuses it): remove it.
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(format!("the seed file cannot be written: {}", e.kind()));
    }
    Ok(pk)
}

/// Seed files rely on owner-only Unix modes; elsewhere (Windows ACLs) the tool refuses to run.
/// The ceremony runs keygen and pack on macOS or Linux.
fn owner_only_platform() -> Result<(), String> {
    if cfg!(unix) {
        Ok(())
    } else {
        Err("seed files need owner-only Unix modes: run this tool on macOS or Linux".into())
    }
}

/// Load the ML-DSA-65 key from its seed file. Refuses a symlink, a file group or others can
/// read (Unix), a length other than 32 bytes and an all-zero seed.
///
/// The symlink check and the open are two calls; an attacker who can swap the path between
/// them already controls the ceremony machine's files (an O_NOFOLLOW open would need libc).
pub fn load_pq_seed_file(path: &Path) -> Result<(PqSigningKey, Vec<u8>), String> {
    owner_only_platform()?;
    let link = std::fs::symlink_metadata(path)
        .map_err(|e| format!("the seed file cannot be read: {}", e.kind()))?;
    if !link.file_type().is_file() {
        return Err("the seed file must be a regular file (not a symlink)".into());
    }
    let mut f = std::fs::File::open(path)
        .map_err(|e| format!("the seed file cannot be read: {}", e.kind()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = f
            .metadata()
            .map_err(|e| format!("the seed file cannot be read: {}", e.kind()))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("the seed file must be owner-only (0600 or 0400)".into());
        }
    }
    let mut seed = Zeroizing::new(Vec::with_capacity(PQ_SEED_LEN + 1));
    f.by_ref()
        .take(PQ_SEED_LEN as u64 + 1)
        .read_to_end(&mut seed)
        .map_err(|e| format!("the seed file cannot be read: {}", e.kind()))?;
    if seed.len() != PQ_SEED_LEN {
        return Err(format!(
            "the seed file must hold exactly {PQ_SEED_LEN} bytes"
        ));
    }
    PqSigningKey::from_seed(PQ_ALG, &seed).map_err(|e| format!("the seed is refused: {e:?}"))
}

/// Pack every capsule directory under `capsules_dir` (one with `manifest.toml` and
/// `capsule.wasm`) into `<dir>/<name>.cps` with both signatures. Verify the complete fleet
/// under the Ed25519 key of `ed_seed` and `pq_pk` before writing any archive. Returns the
/// packed names, sorted.
pub fn pack_fleet_dual(
    capsules_dir: &Path,
    ed_seed: &[u8; 32],
    pq: &PqSigningKey,
    pq_pk: &[u8],
) -> Result<Vec<String>, String> {
    let ed = SigningKey::from_bytes(ed_seed);
    let registry = DualKeyRegistry {
        classical: StaticKeyRegistry {
            bundled: Some(ed.verifying_key().to_bytes()),
            managed: None,
        },
        bundled_pq: Some(pq_pk.to_vec()),
        managed_pq: None,
    };
    let signer = |msg: &[u8]| {
        sign_dual(ed_seed, pq, msg, &mut OsRng)
            .map_err(|e| AgentError::Capsule(format!("dual signing failed: {e:?}")))
    };
    let mut capsule_dirs = Vec::new();
    let entries = std::fs::read_dir(capsules_dir)
        .map_err(|e| format!("read {}: {}", capsules_dir.display(), e.kind()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read {}: {}", capsules_dir.display(), e.kind()))?;
        let dir = entry.path();
        let ty = entry
            .file_type()
            .map_err(|e| format!("read {}: {}", dir.display(), e.kind()))?;
        if ty.is_symlink() {
            return Err(format!(
                "{}: top-level symlink is not a capsule",
                dir.display()
            ));
        }
        if !ty.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        capsule_dirs.push((name, dir));
    }
    if capsule_dirs.is_empty() {
        return Err(format!(
            "{}: no capsule directories",
            capsules_dir.display()
        ));
    }
    capsule_dirs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut staged = Vec::with_capacity(capsule_dirs.len());
    for (name, dir) in capsule_dirs {
        if !dir.join("manifest.toml").is_file() || !dir.join("capsule.wasm").is_file() {
            return Err(format!(
                "{name}: capsule directory needs manifest.toml and capsule.wasm"
            ));
        }
        let source = CapsuleSource::from_dir(&dir).map_err(|e| format!("{name}: {e}"))?;
        let cps = pack_dual(&source, &ed, &signer).map_err(|e| format!("pack {name}: {e}"))?;
        Capsule::from_archive_verified(&cps[..], &registry)
            .map_err(|e| format!("{name} does not verify under the keys to be pinned: {e}"))?;
        staged.push((name, dir, cps));
    }
    let mut names = Vec::with_capacity(staged.len());
    for (name, dir, cps) in staged {
        std::fs::write(dir.join(format!("{name}.cps")), &cps)
            .map_err(|e| format!("write {name}.cps: {}", e.kind()))?;
        names.push(name);
    }
    Ok(names)
}

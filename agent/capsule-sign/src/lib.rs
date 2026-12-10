//! L9-WP18 part 3b: the release tool behind `cit-capsule-sign`.
//!
//! - [`create_pq_seed_file`]: the key ceremony's ML-DSA-65 key. A fresh CSPRNG seed (the 32-byte
//!   FIPS 204 xi) is written raw to a NEW owner-only file (never overwritten); the public key is
//!   returned for `capsule::bundled_key::BUNDLED_PUBLISHER_PQ_KEY`.
//! - [`load_pq_seed_file`] / [`load_ed_seed_file`]: load a seed back from a FILE (a regular,
//!   owner-only, non-zero 32-byte seed, raw or as 64 hex characters the way the 1Password
//!   item field holds it; not a symlink), checking the mode on the open handle. Seeds never
//!   come from argv or the environment.
//! - [`pack_fleet`]: packs every capsule under a directory with BOTH the classical
//!   `publisher.sig` and the dual `publisher.dual` (`pack::pack_dual`; both halves cover the
//!   same content hash, domain-separated by `pq_sig::message` and the citrate-pqc context),
//!   then re-verifies each staged `.cps` with the runtime's verifier, so a wrong seed or key
//!   stops the run before any archive is written. [`KeyCheck::Pinned`] verifies under the keys
//!   compiled into this build (`bundled_key::dual_registry`) and refuses seeds whose public
//!   keys differ from the pins; [`KeyCheck::Test`] verifies under the seeds' own keys
//!   (throwaway keys in tests and rehearsals).
//! - [`resign_fleet`]: the release step after a key pin. Re-signs each existing `.cps` with
//!   both signatures from its own contents, unchanged (content hashes and the allowlist do not
//!   move), under the same checks as [`pack_fleet`]. Packing from loose files is for new
//!   builds; the loose files may lag the shipped archives.
//! - [`verify_fleet`]: loads a fleet directory through the runtime's own production loader
//!   (`CapsuleDispatch::load_from_dir`: content hash, both signatures under the compiled-in
//!   keys, WIT cross-check, fleet allowlist) and refuses unless every capsule is runnable.
//!
//! Signing code lives only in this crate (citrate-pqc `sign`); the runtime links `sig` (verify).
//! Seeds are held in `Zeroizing` buffers and never printed; output is capsule names, content
//! hashes, archive digests and public-key digests.

use std::io::Read;
use std::path::{Path, PathBuf};

use citrate_agent_core::capsule::allowlist::FleetAllowlist;
use citrate_agent_core::capsule::archive::{self, ArchiveContents};
use citrate_agent_core::capsule::bundled_key;
use citrate_agent_core::capsule::dispatch::CapsuleDispatch;
use citrate_agent_core::capsule::pack::{pack_dual, CapsuleSource};
use citrate_agent_core::capsule::pq_sig::{DualKeyRegistry, CAPSULE_DUAL_SIG_FILE};
use citrate_agent_core::capsule::tiers::{PublicKeyRegistry, StaticKeyRegistry};
use citrate_agent_core::capsule::Capsule;
use citrate_agent_core::error::AgentError;
use citrate_pqc::sig::{sign_dual, PqSigAlg, PqSigningKey};
use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const PQ_ALG: PqSigAlg = PqSigAlg::MlDsa65;
const SEED_LEN: usize = 32;
const SEED_HEX_LEN: usize = 2 * SEED_LEN;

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

/// Read a 32-byte seed from `path` (`what` names it in errors). Refuses a symlink or anything
/// but a regular file, a file group or others can read (Unix), and any content other than 32
/// raw bytes or 64 hex characters (with at most one trailing newline, as `op read` prints a
/// hex field). The all-zero check is the caller's.
fn read_seed_file(path: &Path, what: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    owner_only_platform()?;
    let link = std::fs::symlink_metadata(path)
        .map_err(|e| format!("the {what} seed file cannot be read: {}", e.kind()))?;
    if !link.file_type().is_file() {
        return Err(format!(
            "the {what} seed file must be a regular file (not a symlink)"
        ));
    }
    let mut f = std::fs::File::open(path)
        .map_err(|e| format!("the {what} seed file cannot be read: {}", e.kind()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = f
            .metadata()
            .map_err(|e| format!("the {what} seed file cannot be read: {}", e.kind()))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "the {what} seed file must be owner-only (0600 or 0400)"
            ));
        }
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(SEED_HEX_LEN + 2));
    f.by_ref()
        .take(SEED_HEX_LEN as u64 + 2)
        .read_to_end(&mut raw)
        .map_err(|e| format!("the {what} seed file cannot be read: {}", e.kind()))?;
    let shape = || {
        format!(
            "the {what} seed file must hold exactly {SEED_LEN} bytes, or {SEED_HEX_LEN} hex \
             characters"
        )
    };
    match raw.len() {
        SEED_LEN => Ok(raw),
        n if n == SEED_HEX_LEN || (n == SEED_HEX_LEN + 1 && raw[SEED_HEX_LEN] == b'\n') => {
            let mut seed = Zeroizing::new(vec![0u8; SEED_LEN]);
            hex::decode_to_slice(&raw[..SEED_HEX_LEN], seed.as_mut_slice()).map_err(|_| shape())?;
            Ok(seed)
        }
        _ => Err(shape()),
    }
}

/// Load the ML-DSA-65 key from its seed file ([`read_seed_file`] rules; an all-zero seed is
/// refused).
pub fn load_pq_seed_file(path: &Path) -> Result<(PqSigningKey, Vec<u8>), String> {
    let seed = read_seed_file(path, "ML-DSA-65")?;
    PqSigningKey::from_seed(PQ_ALG, &seed).map_err(|e| format!("the seed is refused: {e:?}"))
}

/// Load the bundled-tier Ed25519 publisher seed from its seed file ([`read_seed_file`] rules;
/// an all-zero seed is refused).
pub fn load_ed_seed_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let bytes = read_seed_file(path, "Ed25519")?;
    if bytes.iter().fold(0u8, |acc, b| acc | b) == 0 {
        return Err("the Ed25519 seed is refused: all zero".into());
    }
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

/// SHA-256 of `bytes`, lower-case hex (digests of archives and of PUBLIC keys only).
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Which keys a packed fleet must verify under before anything is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCheck {
    /// The keys compiled into this build (`bundled_key`): the seeds' public keys must equal
    /// `BUNDLED_PUBLISHER_KEY` and `BUNDLED_PUBLISHER_PQ_KEY`, and a PQ key must be pinned.
    /// The owner's re-pack runs this way, on the branch that pins the ceremony key.
    Pinned,
    /// The seeds' own public keys (throwaway keys in tests and rehearsals).
    Test,
}

/// One packed or verified archive: what the tool prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetEntry {
    pub name: String,
    pub content_hash: String,
    /// SHA-256 of the `.cps` bytes, lower-case hex.
    pub cps_sha256: String,
}

/// Where a signing run takes each capsule's contents from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Input {
    /// The loose source files of `<dir>/` (a new build).
    LooseFiles,
    /// The existing `<dir>/<name>.cps`, unchanged (a re-sign: content hashes do not move).
    Archive,
}

/// Pack every capsule directory under `capsules_dir` (one with `manifest.toml` and
/// `capsule.wasm`) from its loose source files into `<dir>/<name>.cps` with both signatures,
/// verified per `check` before any archive is written. With [`KeyCheck::Pinned`] every
/// capsule must also be admitted by the compiled-in fleet allowlist (a content change needs
/// its allowlist update in the same build).
pub fn pack_fleet(
    capsules_dir: &Path,
    ed_seed: &[u8; 32],
    pq: &PqSigningKey,
    pq_pk: &[u8],
    check: KeyCheck,
) -> Result<Vec<FleetEntry>, String> {
    sign_fleet(capsules_dir, ed_seed, pq, pq_pk, check, Input::LooseFiles)
}

/// Re-sign every `<dir>/<name>.cps` under `capsules_dir` in place with both signatures. Each
/// archive's own contents (manifest, WIT, WASM, procedure, gherkin, specs) are packed again
/// unchanged and its old signatures are dropped, so content hashes and the fleet allowlist do
/// not move. Refuses an archive whose contents do not match its declared content hash, and a
/// re-pack whose content hash differs. This is the release step after a key pin.
pub fn resign_fleet(
    capsules_dir: &Path,
    ed_seed: &[u8; 32],
    pq: &PqSigningKey,
    pq_pk: &[u8],
    check: KeyCheck,
) -> Result<Vec<FleetEntry>, String> {
    sign_fleet(capsules_dir, ed_seed, pq, pq_pk, check, Input::Archive)
}

fn sign_fleet(
    capsules_dir: &Path,
    ed_seed: &[u8; 32],
    pq: &PqSigningKey,
    pq_pk: &[u8],
    check: KeyCheck,
    input: Input,
) -> Result<Vec<FleetEntry>, String> {
    let ed_pk = SigningKey::from_bytes(ed_seed).verifying_key().to_bytes();
    let registry = match check {
        KeyCheck::Pinned => {
            pinned_keys_match(&ed_pk, pq_pk)?;
            bundled_key::dual_registry()
        }
        KeyCheck::Test => DualKeyRegistry {
            classical: StaticKeyRegistry {
                bundled: Some(ed_pk),
                managed: None,
            },
            bundled_pq: Some(pq_pk.to_vec()),
            managed_pq: None,
        },
    };
    let allowlist = match check {
        KeyCheck::Pinned => Some(FleetAllowlist::bundled()),
        KeyCheck::Test => None,
    };
    sign_fleet_under(
        capsules_dir,
        ed_seed,
        pq,
        &registry,
        allowlist.as_ref(),
        input,
    )
}

/// [`pack_fleet`] verifying under `ed_seed`'s key and `pq_pk` (the key to be pinned); returns
/// the packed names, sorted.
pub fn pack_fleet_dual(
    capsules_dir: &Path,
    ed_seed: &[u8; 32],
    pq: &PqSigningKey,
    pq_pk: &[u8],
) -> Result<Vec<String>, String> {
    pack_fleet(capsules_dir, ed_seed, pq, pq_pk, KeyCheck::Test)
        .map(|entries| entries.into_iter().map(|e| e.name).collect())
}

/// [`KeyCheck::Pinned`]: the seeds must be the pinned keys' seeds. Errors carry only digests
/// of public keys.
fn pinned_keys_match(ed_pk: &[u8; 32], pq_pk: &[u8]) -> Result<(), String> {
    if ed_pk != &bundled_key::BUNDLED_PUBLISHER_KEY {
        return Err(format!(
            "the Ed25519 seed is not the bundled publisher key's (its public key has sha256 {}, \
             the pinned one {})",
            sha256_hex(ed_pk),
            sha256_hex(&bundled_key::BUNDLED_PUBLISHER_KEY)
        ));
    }
    let pinned = bundled_key::BUNDLED_PUBLISHER_PQ_KEY.ok_or(
        "this build pins no ML-DSA-65 key for the bundled tier, so the dual signatures could \
         not be checked against the pin: run the re-pack on the branch that pins the key",
    )?;
    if pq_pk != pinned {
        return Err(format!(
            "the ML-DSA-65 seed is not the pinned capsule key's (its public key has sha256 {}, \
             the pinned one {})",
            sha256_hex(pq_pk),
            sha256_hex(pinned)
        ));
    }
    Ok(())
}

/// The capsule directories under `capsules_dir`, sorted by name. Refuses a top-level symlink,
/// a directory without `manifest.toml` and `capsule.wasm`, and an empty fleet.
fn capsule_dirs(capsules_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut dirs = Vec::new();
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
        if !dir.join("manifest.toml").is_file() || !dir.join("capsule.wasm").is_file() {
            return Err(format!(
                "{name}: capsule directory needs manifest.toml and capsule.wasm"
            ));
        }
        dirs.push((name, dir));
    }
    if dirs.is_empty() {
        return Err(format!(
            "{}: no capsule directories",
            capsules_dir.display()
        ));
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(dirs)
}

/// The pack inputs of an archive's contents, unchanged.
fn source_of(contents: &ArchiveContents) -> Result<CapsuleSource, String> {
    Ok(CapsuleSource {
        manifest_toml: String::from_utf8(contents.manifest.clone())
            .map_err(|_| "manifest.toml is not UTF-8".to_string())?,
        wit: contents.wit.clone(),
        wasm: contents.wasm.clone(),
        procedure: contents.procedure.clone(),
        gherkin: contents.gherkin.clone(),
        specs: contents.specs.clone(),
    })
}

fn sign_fleet_under(
    capsules_dir: &Path,
    ed_seed: &[u8; 32],
    pq: &PqSigningKey,
    registry: &dyn PublicKeyRegistry,
    allowlist: Option<&FleetAllowlist>,
    input: Input,
) -> Result<Vec<FleetEntry>, String> {
    let ed = SigningKey::from_bytes(ed_seed);
    let signer = |msg: &[u8]| {
        sign_dual(ed_seed, pq, msg, &mut OsRng)
            .map_err(|e| AgentError::Capsule(format!("dual signing failed: {e:?}")))
    };
    let mut staged = Vec::new();
    for (name, dir) in capsule_dirs(capsules_dir)? {
        let (source, keep_hash) = match input {
            Input::LooseFiles => (
                CapsuleSource::from_dir(&dir).map_err(|e| format!("{name}: {e}"))?,
                None,
            ),
            Input::Archive => {
                let bytes = std::fs::read(dir.join(format!("{name}.cps")))
                    .map_err(|e| format!("read {name}.cps: {}", e.kind()))?;
                // Content hash checked against the manifest (signatures are about to be
                // replaced, so they are not checked here; the result is verified below).
                let old = Capsule::from_archive(&bytes[..]).map_err(|e| {
                    format!("{name}.cps does not check out, so it is not re-signed: {e}")
                })?;
                let source = source_of(&old.archive).map_err(|e| format!("{name}: {e}"))?;
                (source, Some(old.manifest.capsule.content_hash))
            }
        };
        let cps = pack_dual(&source, &ed, &signer).map_err(|e| format!("pack {name}: {e}"))?;
        let capsule = Capsule::from_archive_verified(&cps[..], registry)
            .map_err(|e| format!("{name} does not verify under the keys to be pinned: {e}"))?;
        if let Some(kept) = keep_hash {
            if capsule.manifest.capsule.content_hash != kept {
                return Err(format!(
                    "{name}: re-signing changed the content hash ({kept} -> {})",
                    capsule.manifest.capsule.content_hash
                ));
            }
        }
        if let Some(list) = allowlist {
            list.check(&capsule.manifest).map_err(|reason| {
                format!(
                    "{name}: {reason} (a content change needs its allowlist update; to re-sign \
                     the shipped archives use `resign`)"
                )
            })?;
        }
        let entry = FleetEntry {
            name: name.clone(),
            content_hash: capsule.manifest.capsule.content_hash.clone(),
            cps_sha256: sha256_hex(&cps),
        };
        staged.push((entry, dir, cps));
    }
    let mut out = Vec::with_capacity(staged.len());
    for (entry, dir, cps) in staged {
        std::fs::write(dir.join(format!("{}.cps", entry.name)), &cps)
            .map_err(|e| format!("write {}.cps: {}", entry.name, e.kind()))?;
        out.push(entry);
    }
    Ok(out)
}

/// Verify a packed fleet with the runtime's own production loader
/// (`CapsuleDispatch::load_from_dir`: compiled-in keys, both signatures, compiled-in
/// allowlist). Refuses when this build pins no ML-DSA-65 key (the dual signatures would go
/// unchecked), when any capsule is refused or not runnable, when an allowlisted capsule is
/// missing, or when an archive lacks `publisher.dual`.
pub fn verify_fleet(capsules_dir: &Path) -> Result<Vec<FleetEntry>, String> {
    if bundled_key::BUNDLED_PUBLISHER_PQ_KEY.is_none() {
        return Err(
            "this build pins no ML-DSA-65 key for the bundled tier, so the dual signatures \
             would go unchecked: verify on the branch that pins the key"
                .into(),
        );
    }
    let dirs = capsule_dirs(capsules_dir)?;
    let dispatch = CapsuleDispatch::load_from_dir(capsules_dir, None, None, None)
        .map_err(|e| format!("the runtime cannot load {}: {e}", capsules_dir.display()))?;
    let refused = dispatch.refused_capsules();
    if !refused.is_empty() {
        let mut names: Vec<_> = refused.iter().collect();
        names.sort();
        return Err(format!("the runtime refuses: {names:?}"));
    }
    for name in FleetAllowlist::bundled().names() {
        if !dispatch.is_runnable(name) {
            return Err(format!("allowlisted capsule {name} is not runnable"));
        }
    }
    let registry = bundled_key::dual_registry();
    let mut out = Vec::with_capacity(dirs.len());
    for (name, dir) in dirs {
        if !dispatch.is_runnable(&name) {
            return Err(format!("{name} is not runnable"));
        }
        let cps = std::fs::read(dir.join(format!("{name}.cps")))
            .map_err(|e| format!("read {name}.cps: {}", e.kind()))?;
        let contents = archive::read_archive(&cps[..]).map_err(|e| format!("{name}: {e}"))?;
        if !contents.signatures.contains_key(CAPSULE_DUAL_SIG_FILE) {
            return Err(format!("{name}: no SIGNATURES/{CAPSULE_DUAL_SIG_FILE}"));
        }
        let capsule = Capsule::from_archive_verified(&cps[..], &registry)
            .map_err(|e| format!("{name}: {e}"))?;
        out.push(FleetEntry {
            name,
            content_hash: capsule.manifest.capsule.content_hash.clone(),
            cps_sha256: sha256_hex(&cps),
        });
    }
    Ok(out)
}

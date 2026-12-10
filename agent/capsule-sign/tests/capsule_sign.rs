//! L9-WP18 part 3b: the release tool that dual-signs the capsule fleet (test keys only; the
//! production keys come from the owner's key ceremony).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::path::Path;

use citrate_agent_core::capsule::pack::{pack, CapsuleSource};
use citrate_agent_core::capsule::pq_sig::DualKeyRegistry;
use citrate_agent_core::capsule::tiers::StaticKeyRegistry;
use citrate_agent_core::capsule::Capsule;
use citrate_capsule_sign::{create_pq_seed_file, load_pq_seed_file, pack_fleet_dual};
use ed25519_dalek::SigningKey;

const MANIFEST: &str = r#"
[capsule]
name = "sign-test"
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

const ED_SEED: [u8; 32] = [0xab; 32];

fn fleet(root: &Path, names: &[&str]) {
    for n in names {
        let d = root.join(n);
        std::fs::create_dir_all(d.join("wit")).unwrap();
        std::fs::write(d.join("manifest.toml"), MANIFEST).unwrap();
        std::fs::write(
            d.join("wit/world.wit"),
            "package test:capsule@0.1.0;\nworld root {\n}\n",
        )
        .unwrap();
        std::fs::write(d.join("capsule.wasm"), b"\x00asm\x01\x00\x00\x00").unwrap();
        std::fs::write(d.join("procedure.md"), format!("# {n}")).unwrap();
    }
}

fn registry(pq_pk: Option<Vec<u8>>) -> DualKeyRegistry {
    DualKeyRegistry {
        classical: StaticKeyRegistry {
            bundled: Some(SigningKey::from_bytes(&ED_SEED).verifying_key().to_bytes()),
            managed: None,
        },
        bundled_pq: pq_pk,
        managed_pq: None,
    }
}

#[cfg(unix)]
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn keygen_writes_an_owner_only_seed_and_never_overwrites() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("capsule-pq.seed");
    let pk = create_pq_seed_file(&p).expect("keygen");
    assert_eq!(pk.len(), 1952, "ML-DSA-65 public key");
    assert_eq!(
        std::fs::read(&p).unwrap().len(),
        32,
        "the FIPS 204 seed, raw"
    );
    #[cfg(unix)]
    assert_eq!(mode(&p), 0o600);
    assert!(
        create_pq_seed_file(&p).is_err(),
        "an existing seed file is never overwritten"
    );
    let (_, again) = load_pq_seed_file(&p).expect("load");
    assert_eq!(again, pk, "the saved seed reloads the same key");
}

#[cfg(unix)]
#[test]
fn load_refuses_a_shared_short_zero_or_linked_seed_file() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("seed");
    create_pq_seed_file(&p).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(load_pq_seed_file(&p).is_err(), "group-readable");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(load_pq_seed_file(&p).is_ok(), "0400 is fine");

    for (name, bytes) in [
        ("short", vec![7u8; 31]),
        ("long", vec![7u8; 33]),
        ("zero", vec![0u8; 32]),
    ] {
        let q = t.path().join(name);
        std::fs::write(&q, &bytes).unwrap();
        std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_pq_seed_file(&q).is_err(), "{name} seed refused");
    }

    let link = t.path().join("link");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert!(
        load_pq_seed_file(&link).is_err(),
        "a symlinked seed file is refused"
    );
}

#[test]
fn the_dual_signed_fleet_loads_under_the_pinned_keys_only() {
    let t = tempfile::tempdir().unwrap();
    let caps = t.path().join("capsules");
    fleet(&caps, &["alpha", "beta"]);
    let seed = t.path().join("pq.seed");
    create_pq_seed_file(&seed).unwrap();
    let (pq, pq_pk) = load_pq_seed_file(&seed).unwrap();

    let names = pack_fleet_dual(&caps, &ED_SEED, &pq, &pq_pk).expect("pack fleet");
    assert_eq!(names, vec!["alpha".to_string(), "beta".to_string()]);
    for n in &names {
        let cps = std::fs::read(caps.join(n).join(format!("{n}.cps"))).unwrap();
        Capsule::from_archive_verified(&cps[..], &registry(Some(pq_pk.clone())))
            .expect("loads with both keys pinned");
        Capsule::from_archive_verified(&cps[..], &registry(None))
            .expect("loads on a runtime with no PQ key pinned (before the ceremony)");
        let other = t.path().join(format!("other-{n}.seed"));
        let other_pk = create_pq_seed_file(&other).unwrap();
        assert!(
            Capsule::from_archive_verified(&cps[..], &registry(Some(other_pk))).is_err(),
            "refused where another PQ key is pinned"
        );
    }
}

#[test]
fn a_classical_only_capsule_is_refused_once_the_pq_key_is_pinned() {
    let t = tempfile::tempdir().unwrap();
    let caps = t.path().join("capsules");
    fleet(&caps, &["gamma"]);
    let seed = t.path().join("pq.seed");
    let pq_pk = create_pq_seed_file(&seed).unwrap();
    let src = CapsuleSource::from_dir(&caps.join("gamma")).expect("source");
    let classical = pack(&src, &SigningKey::from_bytes(&ED_SEED)).expect("pack");
    assert!(Capsule::from_archive_verified(&classical[..], &registry(Some(pq_pk))).is_err());
}

#[test]
fn packing_refuses_a_pq_public_key_that_is_not_the_seeds() {
    // The tool re-verifies every capsule it wrote under the PQ key it is told to pin; a
    // mismatch (wrong seed file for the key the release will pin) stops the run.
    let t = tempfile::tempdir().unwrap();
    let caps = t.path().join("capsules");
    fleet(&caps, &["delta"]);
    let (pq, _) = {
        let s = t.path().join("a.seed");
        create_pq_seed_file(&s).unwrap();
        load_pq_seed_file(&s).unwrap()
    };
    let wrong_pk = create_pq_seed_file(&t.path().join("b.seed")).unwrap();
    assert!(pack_fleet_dual(&caps, &ED_SEED, &pq, &wrong_pk).is_err());
}

#[test]
fn source_refuses_unreadable_or_unexpected_optional_entries() {
    let t = tempfile::tempdir().unwrap();
    let caps = t.path().join("capsules");
    fleet(&caps, &["alpha"]);
    let alpha = caps.join("alpha");

    // An existing optional path that is not a directory must not look like an absent one.
    std::fs::write(alpha.join("specs"), b"not a directory").unwrap();
    assert!(CapsuleSource::from_dir(&alpha).is_err());
    std::fs::remove_file(alpha.join("specs")).unwrap();

    // A nested directory would otherwise be silently omitted from the signed body.
    std::fs::create_dir_all(alpha.join("gherkin/nested")).unwrap();
    assert!(CapsuleSource::from_dir(&alpha).is_err());
}

#[test]
fn fleet_refuses_an_incomplete_capsule_directory() {
    let t = tempfile::tempdir().unwrap();
    let caps = t.path().join("capsules");
    fleet(&caps, &["alpha"]);
    std::fs::create_dir(caps.join("unfinished")).unwrap();
    let seed = t.path().join("pq.seed");
    create_pq_seed_file(&seed).unwrap();
    let (pq, pq_pk) = load_pq_seed_file(&seed).unwrap();
    assert!(pack_fleet_dual(&caps, &ED_SEED, &pq, &pq_pk).is_err());
}

#[test]
fn fleet_refuses_an_empty_directory() {
    let t = tempfile::tempdir().unwrap();
    let caps = t.path().join("capsules");
    std::fs::create_dir(&caps).unwrap();
    let seed = t.path().join("pq.seed");
    create_pq_seed_file(&seed).unwrap();
    let (pq, pq_pk) = load_pq_seed_file(&seed).unwrap();
    assert!(pack_fleet_dual(&caps, &ED_SEED, &pq, &pq_pk).is_err());
}

#[cfg(unix)]
#[test]
fn fleet_refuses_a_top_level_symlink() {
    let t = tempfile::tempdir().unwrap();
    let caps = t.path().join("capsules");
    fleet(&caps, &["alpha"]);
    std::os::unix::fs::symlink(caps.join("alpha"), caps.join("alias")).unwrap();
    let seed = t.path().join("pq.seed");
    create_pq_seed_file(&seed).unwrap();
    let (pq, pq_pk) = load_pq_seed_file(&seed).unwrap();
    assert!(pack_fleet_dual(&caps, &ED_SEED, &pq, &pq_pk).is_err());
    assert!(!caps.join("alpha/alpha.cps").exists());
}

#[test]
fn fleet_does_not_write_any_capsule_if_a_later_one_is_incomplete() {
    let t = tempfile::tempdir().unwrap();
    let caps = t.path().join("capsules");
    fleet(&caps, &["alpha", "beta"]);
    // Pick the last entry in this filesystem's iteration order so the old streaming
    // implementation writes the first archive before discovering the incomplete one.
    let order: Vec<_> = std::fs::read_dir(&caps)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(order.len(), 2);
    std::fs::remove_file(caps.join(&order[1]).join("capsule.wasm")).unwrap();
    let seed = t.path().join("pq.seed");
    create_pq_seed_file(&seed).unwrap();
    let (pq, pq_pk) = load_pq_seed_file(&seed).unwrap();
    assert!(pack_fleet_dual(&caps, &ED_SEED, &pq, &pq_pk).is_err());
    for name in &order {
        assert!(
            !caps.join(name).join(format!("{name}.cps")).exists(),
            "a failed fleet must not leave a partial release archive"
        );
    }
}

// ── CAPSULE-PQ: the dual-signing mode behind the fleet re-pack (throwaway keys only) ──

use std::process::{Command, Output};

use citrate_capsule_sign::{load_ed_seed_file, pack_fleet, sha256_hex, KeyCheck};

/// Write `bytes` to a new owner-only file.
#[cfg(unix)]
fn secret_file(p: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(p, bytes).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Run the tool with no seed in its environment.
fn tool(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cit-capsule-sign"))
        .args(args)
        .env_remove("CITRATE_CAPSULE_SIGNING_SEED")
        .env_remove("CITRATE_CAPSULE_PQ_SEED_FILE")
        .output()
        .unwrap()
}

fn no_cps(caps: &Path, names: &[&str]) {
    for n in names {
        assert!(
            !caps.join(n).join(format!("{n}.cps")).exists(),
            "{n}.cps must not be written"
        );
    }
}

struct Throwaway {
    _dir: tempfile::TempDir,
    caps: std::path::PathBuf,
    ed_file: std::path::PathBuf,
    pq_file: std::path::PathBuf,
    pq_seed_hex: String,
    pq_pk: Vec<u8>,
}

/// A two-capsule fleet, the Ed25519 seed as hex (the 1Password field's form, with the trailing
/// newline `op read` prints) and a fresh ML-DSA-65 seed, raw.
#[cfg(unix)]
fn throwaway() -> Throwaway {
    let t = tempfile::tempdir().unwrap();
    let caps = t.path().join("capsules");
    fleet(&caps, &["alpha", "beta"]);
    let ed_file = t.path().join("ed.seed");
    secret_file(&ed_file, format!("{}\n", hex::encode(ED_SEED)).as_bytes());
    let pq_file = t.path().join("pq.seed");
    let pq_pk = create_pq_seed_file(&pq_file).unwrap();
    let pq_seed_hex = hex::encode(std::fs::read(&pq_file).unwrap());
    Throwaway {
        _dir: t,
        caps,
        ed_file,
        pq_file,
        pq_seed_hex,
        pq_pk,
    }
}

#[cfg(unix)]
#[test]
fn seed_files_may_hold_the_seed_as_hex_the_way_the_vault_field_does() {
    let t = tempfile::tempdir().unwrap();
    let raw = t.path().join("raw.seed");
    let pk = create_pq_seed_file(&raw).unwrap();
    let seed_hex = hex::encode(std::fs::read(&raw).unwrap());
    for (name, body) in [
        ("hex", seed_hex.clone()),
        ("hex-newline", format!("{seed_hex}\n")),
        ("upper", seed_hex.to_uppercase()),
    ] {
        let p = t.path().join(name);
        secret_file(&p, body.as_bytes());
        let (_, again) = load_pq_seed_file(&p).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(again, pk, "{name}: the same key as the raw seed");
    }
    for (name, body) in [
        ("short-hex", seed_hex[..62].to_string()),
        ("not-hex", "zz".repeat(32)),
        ("two-newlines", format!("{seed_hex}\n\n")),
        ("crlf", format!("{seed_hex}\r\n")),
        ("leading-space", format!(" {seed_hex}")),
        ("zero-hex", "00".repeat(32)),
    ] {
        let p = t.path().join(name);
        secret_file(&p, body.as_bytes());
        assert!(load_pq_seed_file(&p).is_err(), "{name} refused");
    }
}

#[cfg(unix)]
#[test]
fn the_ed25519_seed_file_follows_the_same_rules() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("ed.seed");
    secret_file(&p, &ED_SEED);
    assert_eq!(*load_ed_seed_file(&p).unwrap(), ED_SEED);
    let h = t.path().join("ed.hex");
    secret_file(&h, format!("{}\n", hex::encode(ED_SEED)).as_bytes());
    assert_eq!(*load_ed_seed_file(&h).unwrap(), ED_SEED);
    std::fs::set_permissions(&h, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_ed_seed_file(&h).is_err(), "world-readable");
    let z = t.path().join("zero");
    secret_file(&z, &[0u8; 32]);
    assert!(load_ed_seed_file(&z).is_err(), "all-zero");
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert!(load_ed_seed_file(&link).is_err(), "symlink");
}

/// The dual mode end to end through the binary: both seeds from files, every archive
/// verifies with both keys pinned, and the output is names, content hashes and digests only.
#[cfg(unix)]
#[test]
fn pack_dual_signs_from_seed_files_and_prints_only_names_and_digests() {
    let k = throwaway();
    let out = tool(&[
        "pack",
        "--ed-seed-file",
        k.ed_file.to_str().unwrap(),
        "--pq-seed-file",
        k.pq_file.to_str().unwrap(),
        "--test-keys",
        k.caps.to_str().unwrap(),
    ]);
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "{stderr}");
    for n in ["alpha", "beta"] {
        let cps = std::fs::read(k.caps.join(n).join(format!("{n}.cps"))).unwrap();
        let capsule = Capsule::from_archive_verified(&cps[..], &registry(Some(k.pq_pk.clone())))
            .expect("both signatures verify with both keys pinned");
        let line = format!(
            "capsule {n} {} cps-sha256:{}",
            capsule.manifest.capsule.content_hash,
            sha256_hex(&cps)
        );
        assert!(stdout.lines().any(|l| l == line), "{line} in {stdout}");
    }
    let ed_pk = SigningKey::from_bytes(&ED_SEED).verifying_key().to_bytes();
    assert!(stdout.contains(&format!("ed25519-pub-sha256:{}", sha256_hex(&ed_pk))));
    assert!(stdout.contains(&format!("ml-dsa-65-pub-sha256:{}", sha256_hex(&k.pq_pk))));
    for l in stdout.lines() {
        assert!(
            l.starts_with("capsule ")
                || l.starts_with("ed25519-pub-sha256:")
                || l.starts_with("ml-dsa-65-pub-sha256:")
                || l == "keys:test",
            "unexpected output line {l:?}"
        );
    }
    for secret in [
        hex::encode(ED_SEED),
        k.pq_seed_hex.clone(),
        hex::encode(&k.pq_pk),
    ] {
        let lower = secret.to_lowercase();
        assert!(
            !stdout.to_lowercase().contains(&lower),
            "key material on stdout"
        );
        assert!(
            !stderr.to_lowercase().contains(&lower),
            "key material on stderr"
        );
    }
}

#[cfg(unix)]
#[test]
fn pack_refuses_classical_only_output() {
    let k = throwaway();
    let out = tool(&[
        "pack",
        "--ed-seed-file",
        k.ed_file.to_str().unwrap(),
        "--test-keys",
        k.caps.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("classical-only output refused"));
    no_cps(&k.caps, &["alpha", "beta"]);
}

/// Seeds never come from argv or the environment: a seed flag is unknown, a seed in
/// CITRATE_CAPSULE_SIGNING_SEED stops the tool, and the old PQ seed-path variable is not read.
#[cfg(unix)]
#[test]
fn pack_reads_seeds_from_files_only_never_argv_or_env() {
    let k = throwaway();
    let ed = k.ed_file.to_str().unwrap();
    let pq = k.pq_file.to_str().unwrap();
    let caps = k.caps.to_str().unwrap();

    let argv = tool(&[
        "pack",
        "--ed-seed-file",
        ed,
        "--pq-seed",
        &k.pq_seed_hex,
        "--test-keys",
        caps,
    ]);
    assert_eq!(argv.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&argv.stderr).contains("unknown option --pq-seed"));
    assert!(
        !String::from_utf8_lossy(&argv.stderr).contains(&k.pq_seed_hex),
        "a refused argv seed is not echoed"
    );

    let env_seed = Command::new(env!("CARGO_BIN_EXE_cit-capsule-sign"))
        .args([
            "pack",
            "--ed-seed-file",
            ed,
            "--pq-seed-file",
            pq,
            "--test-keys",
            caps,
        ])
        .env("CITRATE_CAPSULE_SIGNING_SEED", hex::encode(ED_SEED))
        .output()
        .unwrap();
    assert_eq!(env_seed.status.code(), Some(2));
    let msg = String::from_utf8_lossy(&env_seed.stderr);
    assert!(msg.contains("CITRATE_CAPSULE_SIGNING_SEED is set"), "{msg}");
    assert!(
        !msg.contains(&hex::encode(ED_SEED)),
        "the env seed is not echoed"
    );

    let env_path = Command::new(env!("CARGO_BIN_EXE_cit-capsule-sign"))
        .args(["pack", "--ed-seed-file", ed, "--test-keys", caps])
        .env_remove("CITRATE_CAPSULE_SIGNING_SEED")
        .env("CITRATE_CAPSULE_PQ_SEED_FILE", pq)
        .output()
        .unwrap();
    assert_eq!(
        env_path.status.code(),
        Some(2),
        "the PQ seed path is a flag, not env"
    );
    no_cps(&k.caps, &["alpha", "beta"]);
}

/// Without --test-keys the seeds must be the compiled-in keys' seeds: throwaway seeds are
/// refused before anything is written (no PQ key pinned in this build, or a different one).
#[cfg(unix)]
#[test]
fn pack_without_test_keys_requires_the_compiled_in_keys() {
    let k = throwaway();
    let out = tool(&[
        "pack",
        "--ed-seed-file",
        k.ed_file.to_str().unwrap(),
        "--pq-seed-file",
        k.pq_file.to_str().unwrap(),
        k.caps.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("pinned"));
    no_cps(&k.caps, &["alpha", "beta"]);

    let (pq, pq_pk) = load_pq_seed_file(&k.pq_file).unwrap();
    let ed = load_ed_seed_file(&k.ed_file).unwrap();
    assert!(pack_fleet(&k.caps, &ed, &pq, &pq_pk, KeyCheck::Pinned).is_err());
    no_cps(&k.caps, &["alpha", "beta"]);
}

/// `verify` is the runtime's own loader under the compiled-in keys: a fleet signed with
/// throwaway keys never passes it.
#[cfg(unix)]
#[test]
fn verify_refuses_a_fleet_not_signed_for_the_compiled_in_keys() {
    let k = throwaway();
    let packed = tool(&[
        "pack",
        "--ed-seed-file",
        k.ed_file.to_str().unwrap(),
        "--pq-seed-file",
        k.pq_file.to_str().unwrap(),
        "--test-keys",
        k.caps.to_str().unwrap(),
    ]);
    assert!(packed.status.success());
    let out = tool(&["verify", k.caps.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty(), "no capsule line for a refused fleet");
}

// ── CAPSULE-PQ: re-sign the shipped archives, contents unchanged (rehearsal finding) ──
//
// The rehearsal showed that packing the in-tree fleet from its loose files changes 5 of 9
// content hashes (the loose procedure.md and one manifest moved on after the archives were
// built), so the allowlist refuses them. A key-pin release re-signs the archives as they are.

use citrate_capsule_sign::resign_fleet;

/// The fleet as classical-only archives (the state of the in-tree fleet before the pin),
/// with the loose procedure.md edited afterwards.
#[cfg(unix)]
fn classical_fleet_with_drifted_loose_files(k: &Throwaway) -> Vec<(String, String, Vec<u8>)> {
    let mut before = Vec::new();
    for n in ["alpha", "beta"] {
        let dir = k.caps.join(n);
        let src = CapsuleSource::from_dir(&dir).unwrap();
        let cps = pack(&src, &SigningKey::from_bytes(&ED_SEED)).unwrap();
        std::fs::write(dir.join(format!("{n}.cps")), &cps).unwrap();
        let hash = Capsule::from_archive(&cps[..])
            .unwrap()
            .manifest
            .capsule
            .content_hash;
        std::fs::write(dir.join("procedure.md"), "# edited after the release").unwrap();
        before.push((n.to_string(), hash, cps));
    }
    before
}

#[cfg(unix)]
#[test]
fn resign_keeps_each_archives_contents_and_replaces_only_the_signatures() {
    let k = throwaway();
    let before = classical_fleet_with_drifted_loose_files(&k);
    let out = tool(&[
        "resign",
        "--ed-seed-file",
        k.ed_file.to_str().unwrap(),
        "--pq-seed-file",
        k.pq_file.to_str().unwrap(),
        "--test-keys",
        k.caps.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    for (n, hash, old) in &before {
        let cps = std::fs::read(k.caps.join(n).join(format!("{n}.cps"))).unwrap();
        let capsule = Capsule::from_archive_verified(&cps[..], &registry(Some(k.pq_pk.clone())))
            .expect("both signatures verify with both keys pinned");
        assert_eq!(
            &capsule.manifest.capsule.content_hash, hash,
            "{n}: hash kept"
        );
        let old = citrate_agent_core::capsule::archive::read_archive(&old[..]).unwrap();
        assert_eq!(
            capsule.archive.procedure, old.procedure,
            "{n}: archive body, not loose files"
        );
        assert_eq!(
            capsule.archive.manifest, old.manifest,
            "{n}: manifest unchanged"
        );
        assert!(stdout.contains(&format!(
            "capsule {n} {hash} cps-sha256:{}",
            sha256_hex(&cps)
        )));
    }
}

#[cfg(unix)]
#[test]
fn resign_refuses_an_archive_that_does_not_check_out_and_writes_nothing() {
    let k = throwaway();
    let before = classical_fleet_with_drifted_loose_files(&k);
    // beta.cps keeps its manifest (and so its declared content hash) but its body changes.
    let mut lying = citrate_agent_core::capsule::archive::read_archive(&before[1].2[..]).unwrap();
    lying.wasm.push(0);
    std::fs::write(k.caps.join("beta").join("beta.cps"), tamper_tar(&lying)).unwrap();
    let (pq, pq_pk) = load_pq_seed_file(&k.pq_file).unwrap();
    let ed = load_ed_seed_file(&k.ed_file).unwrap();
    let err = resign_fleet(&k.caps, &ed, &pq, &pq_pk, KeyCheck::Test).expect_err("refused");
    assert!(err.contains("beta.cps does not check out"), "{err}");
    let alpha = std::fs::read(k.caps.join("alpha").join("alpha.cps")).unwrap();
    assert_eq!(
        alpha, before[0].2,
        "nothing is written when any archive is refused"
    );
}

/// Tar + zstd `contents` exactly as given (no re-hash, no re-sign).
fn tamper_tar(c: &citrate_agent_core::capsule::archive::ArchiveContents) -> Vec<u8> {
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("manifest.toml".into(), c.manifest.clone()),
        ("capsule.wit".into(), c.wit.clone()),
        ("capsule.wasm".into(), c.wasm.clone()),
        ("procedure.md".into(), c.procedure.clone()),
    ];
    for (p, b) in c.gherkin.iter().chain(c.specs.iter()) {
        entries.push((p.clone(), b.clone()));
    }
    for (name, b) in &c.signatures {
        entries.push((format!("SIGNATURES/{name}"), b.clone()));
    }
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for (path, bytes) in &entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, bytes.as_slice())
                .unwrap();
        }
        builder.finish().unwrap();
    }
    zstd::encode_all(&tar_buf[..], 3).unwrap()
}

#[cfg(unix)]
#[test]
fn resign_refuses_classical_only_output_too() {
    let k = throwaway();
    classical_fleet_with_drifted_loose_files(&k);
    let out = tool(&[
        "resign",
        "--ed-seed-file",
        k.ed_file.to_str().unwrap(),
        "--test-keys",
        k.caps.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("classical-only output refused"));
}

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

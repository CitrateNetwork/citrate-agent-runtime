//! `cit-capsule-sign`: dual-sign the capsule fleet (L9-WP18). Release tooling only.
//!
//! ```text
//! cit-capsule-sign keygen <new-seed-file>     # the key ceremony: prints PQ_PUBKEY=<hex>
//! cit-capsule-sign pack [capsules_dir]        # Ed25519 seed as for cit-capsule-pack
//!                                             # (CITRATE_CAPSULE_SIGNING_SEED or the gitignored
//!                                             # .capsule-signing-key.env); PQ seed FILE path in
//!                                             # CITRATE_CAPSULE_PQ_SEED_FILE
//! ```
//! Production keys come only from the owner's ceremony; tests use throwaway keys.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use citrate_capsule_sign::{
    create_pq_seed_file, load_pq_seed_file, pack_fleet_dual, PQ_SEED_FILE_ENV,
};
use zeroize::Zeroizing;

fn repo_root() -> PathBuf {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    here.parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(here)
}

fn parse_seed_hex(h: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let bytes = Zeroizing::new(hex::decode(h.trim()).map_err(|_| "the Ed25519 seed must be hex")?);
    let mut s = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 {
        return Err("the Ed25519 seed must be 32 bytes (64 hex chars)".into());
    }
    s.copy_from_slice(&bytes);
    Ok(s)
}

/// The bundled-tier Ed25519 seed, from the same places `cit-capsule-pack` reads.
fn load_ed_seed(repo: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    if let Ok(h) = std::env::var("CITRATE_CAPSULE_SIGNING_SEED") {
        return parse_seed_hex(&h);
    }
    let file = repo.join(".capsule-signing-key.env");
    let contents = Zeroizing::new(std::fs::read_to_string(&file).map_err(|_| {
        "no Ed25519 seed: set CITRATE_CAPSULE_SIGNING_SEED or write .capsule-signing-key.env"
    })?);
    for line in contents.lines() {
        if let Some(v) = line.trim().strip_prefix("CITRATE_CAPSULE_SIGNING_SEED=") {
            return parse_seed_hex(v);
        }
    }
    Err("no CITRATE_CAPSULE_SIGNING_SEED line in .capsule-signing-key.env".into())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let out = args
                .get(1)
                .ok_or("usage: cit-capsule-sign keygen <new-seed-file>")?;
            let pk = create_pq_seed_file(Path::new(out))?;
            eprintln!("seed written (owner-only) to {out}; keep two offline copies");
            println!("PQ_PUBKEY={}", hex::encode(pk));
            Ok(())
        }
        Some("pack") => {
            let repo = repo_root();
            let dir = args
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(|| repo.join("capsules"));
            let ed = load_ed_seed(&repo)?;
            let seed_file = std::env::var(PQ_SEED_FILE_ENV)
                .map_err(|_| format!("set {PQ_SEED_FILE_ENV} to the PQ seed file's path"))?;
            let (pq, pq_pk) = load_pq_seed_file(Path::new(&seed_file))?;
            let names = pack_fleet_dual(&dir, &ed, &pq, &pq_pk)?;
            eprintln!(
                "{} capsules dual-signed and re-verified: {names:?}",
                names.len()
            );
            println!("PQ_PUBKEY={}", hex::encode(pq_pk));
            Ok(())
        }
        _ => Err("usage: cit-capsule-sign keygen <new-seed-file> | pack [capsules_dir]".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cit-capsule-sign: {e}");
            ExitCode::from(2)
        }
    }
}

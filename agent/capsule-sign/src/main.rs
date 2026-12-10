//! `cit-capsule-sign`: dual-sign the capsule fleet (L9-WP18). Release tooling only.
//!
//! ```text
//! cit-capsule-sign keygen <new-seed-file>       # the key ceremony: prints PQ_PUBKEY=<hex>
//! cit-capsule-sign pack --ed-seed-file <file> --pq-seed-file <file> [--test-keys] [capsules_dir]
//! cit-capsule-sign resign --ed-seed-file <file> --pq-seed-file <file> [--test-keys] [capsules_dir]
//! cit-capsule-sign verify [capsules_dir]        # the runtime's own loader, compiled-in keys
//! ```
//!
//! `pack` (from the loose source files) and `resign` (each existing `.cps`, contents unchanged:
//! the release step after a key pin) write the classical `publisher.sig` AND the Ed25519 +
//! ML-DSA-65 `publisher.dual` over the same content hash; there is no classical-only mode
//! (`--pq-seed-file` is required). Without `--test-keys` every capsule must also pass the
//! compiled-in fleet allowlist before anything is written.
//! Both seeds come from FILES named by flag (owner-only, 32 raw bytes or 64 hex characters),
//! never from argv or the environment; a seed found in `CITRATE_CAPSULE_SIGNING_SEED` stops the
//! tool. Without `--test-keys` the seeds' public keys must equal the keys compiled into this
//! build (`bundled_key`), and every archive is verified under them before any is written.
//! Output: one `capsule <name> <content_hash> cps-sha256:<hex>` line per capsule and the
//! SHA-256 of each public key. Never key material.
//! Production keys come only from the owner's ceremony; tests use throwaway keys.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use citrate_capsule_sign::{
    create_pq_seed_file, load_ed_seed_file, load_pq_seed_file, pack_fleet, resign_fleet,
    sha256_hex, verify_fleet, FleetEntry, KeyCheck,
};
use ed25519_dalek::SigningKey;

const USAGE: &str = "usage: cit-capsule-sign keygen <new-seed-file> | pack|resign --ed-seed-file \
                     <file> --pq-seed-file <file> [--test-keys] [capsules_dir] | verify \
                     [capsules_dir]";

/// A seed in the environment is already a leak (it is inherited and readable by every child
/// and, on Linux, through /proc). The tool reads seeds from files only and refuses to run
/// beside one.
const SEED_ENV_VARS: [&str; 1] = ["CITRATE_CAPSULE_SIGNING_SEED"];

fn repo_root() -> PathBuf {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    here.parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(here)
}

struct PackArgs {
    ed_seed_file: Option<PathBuf>,
    pq_seed_file: Option<PathBuf>,
    test_keys: bool,
    dir: Option<PathBuf>,
}

fn parse_pack(args: &[String]) -> Result<PackArgs, String> {
    let mut out = PackArgs {
        ed_seed_file: None,
        pq_seed_file: None,
        test_keys: false,
        dir: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--ed-seed-file" | "--pq-seed-file" => {
                let v = it.next().ok_or(format!("{a} needs a file path"))?;
                let slot = if a == "--ed-seed-file" {
                    &mut out.ed_seed_file
                } else {
                    &mut out.pq_seed_file
                };
                if slot.replace(PathBuf::from(v)).is_some() {
                    return Err(format!("{a} given twice"));
                }
            }
            "--test-keys" => out.test_keys = true,
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown option {flag} (seeds are read from files only)\n{USAGE}"
                ))
            }
            dir => {
                if out.dir.replace(PathBuf::from(dir)).is_some() {
                    return Err(format!("more than one capsules_dir\n{USAGE}"));
                }
            }
        }
    }
    Ok(out)
}

fn print_entries(entries: &[FleetEntry]) {
    for e in entries {
        println!(
            "capsule {} {} cps-sha256:{}",
            e.name, e.content_hash, e.cps_sha256
        );
    }
}

fn run() -> Result<(), String> {
    for var in SEED_ENV_VARS {
        if std::env::var_os(var).is_some() {
            return Err(format!(
                "{var} is set: a seed in the environment is refused. Unset it; seeds are read \
                 only from files (--ed-seed-file, --pq-seed-file)"
            ));
        }
    }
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
        Some(cmd @ ("pack" | "resign")) => {
            let a = parse_pack(&args[1..])?;
            let pq_file = a.pq_seed_file.ok_or(
                "classical-only output refused: --pq-seed-file is required (every capsule gets \
                 the classical AND the ML-DSA-65 dual signature)",
            )?;
            let ed_file = a.ed_seed_file.ok_or("--ed-seed-file is required")?;
            let dir = a.dir.unwrap_or_else(|| repo_root().join("capsules"));
            let ed = load_ed_seed_file(&ed_file)?;
            let (pq, pq_pk) = load_pq_seed_file(&pq_file)?;
            let check = if a.test_keys {
                KeyCheck::Test
            } else {
                KeyCheck::Pinned
            };
            let entries = if cmd == "resign" {
                resign_fleet(&dir, &ed, &pq, &pq_pk, check)?
            } else {
                pack_fleet(&dir, &ed, &pq, &pq_pk, check)?
            };
            print_entries(&entries);
            let ed_pk = SigningKey::from_bytes(&ed).verifying_key().to_bytes();
            println!("ed25519-pub-sha256:{}", sha256_hex(&ed_pk));
            println!("ml-dsa-65-pub-sha256:{}", sha256_hex(&pq_pk));
            println!("keys:{}", if a.test_keys { "test" } else { "pinned" });
            eprintln!(
                "{} capsules dual-signed and verified before writing",
                entries.len()
            );
            Ok(())
        }
        Some("verify") => {
            let dir = match &args[1..] {
                [] => repo_root().join("capsules"),
                [d] if !d.starts_with('-') => PathBuf::from(d),
                _ => return Err(USAGE.into()),
            };
            let entries = verify_fleet(&dir)?;
            print_entries(&entries);
            eprintln!(
                "{} capsules load through the runtime's loader under the compiled-in keys",
                entries.len()
            );
            Ok(())
        }
        _ => Err(USAGE.into()),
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

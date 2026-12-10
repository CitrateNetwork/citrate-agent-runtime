#!/usr/bin/env bash
# CAPSULE-PQ (L9-WP18): re-sign the shipped capsule fleet (capsules/<name>/<name>.cps) with the
# bundled publisher's Ed25519 seed AND the capsule ML-DSA-65 seed, then verify every archive
# with the runtime's own loader under the keys compiled into this checkout.
#
# Re-sign, not re-build: each archive's own contents are packed again unchanged (`resign`), so
# content hashes and the fleet allowlist do not move. The loose files beside the archives may
# lag them (procedure.md and echo-chain/manifest.toml do today) and are not used.
#
# usage: scripts/repack-capsule-fleet.sh --ed-seed-file <file> --pq-seed-file <file>
#
# - Run it on a build host, from a clean checkout of the branch that pins
#   BUNDLED_PUBLISHER_PQ_KEY. The tool compares both seeds' public keys with the keys compiled
#   into this checkout and refuses a mismatch before anything is written.
# - Seed files: owner-only (0600 or 0400) regular files, ideally on tmpfs; 32 raw bytes or 64
#   hex characters (the 1Password field's form). This script never reads, copies or prints
#   them; it passes their PATHS to cit-capsule-sign. It does not delete them: the caller
#   shreds them (see HANDOFF CAPSULE-PQ for the owner step).
# - Seeds never go in argv or the environment; a seed in CITRATE_CAPSULE_SIGNING_SEED stops the
#   run.
# - Output: capsule names, content hashes, archive digests and public-key digests. Never key
#   material.
# - test-fixtures/capsules is NOT re-signed: a test capsule never carries a release signature
#   (the unit tests re-sign it with throwaway keys, capsule::test_fleet).
set -euo pipefail
umask 077

usage() {
  echo "usage: $0 --ed-seed-file <file> --pq-seed-file <file>" >&2
  exit 2
}

ed_file=""
pq_file=""
while [ $# -gt 0 ]; do
  case "$1" in
    --ed-seed-file) [ $# -ge 2 ] || usage; ed_file="$2"; shift 2 ;;
    --pq-seed-file) [ $# -ge 2 ] || usage; pq_file="$2"; shift 2 ;;
    *) usage ;;
  esac
done
[ -n "$ed_file" ] && [ -n "$pq_file" ] || usage

if [ -n "${CITRATE_CAPSULE_SIGNING_SEED+x}" ]; then
  echo "refused: CITRATE_CAPSULE_SIGNING_SEED is set; unset it (seeds are read from files only)" >&2
  exit 2
fi
for f in "$ed_file" "$pq_file"; do
  if [ -L "$f" ] || [ ! -f "$f" ]; then
    echo "refused: $f must be a regular file (not a symlink)" >&2
    exit 2
  fi
done
# Absolute paths: the tool runs from the repo root.
ed_file="$(cd "$(dirname "$ed_file")" && pwd)/$(basename "$ed_file")"
pq_file="$(cd "$(dirname "$pq_file")" && pwd)/$(basename "$pq_file")"

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"
if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "refused: the checkout has uncommitted changes; re-pack from a clean checkout" >&2
  exit 2
fi
echo "repo $(git rev-parse HEAD)"

tool() {
  cargo run --locked --release --quiet -p citrate-capsule-sign --bin cit-capsule-sign -- "$@"
}

echo "== resign (dual: Ed25519 publisher.sig + Ed25519/ML-DSA-65 publisher.dual, contents unchanged)"
tool resign --ed-seed-file "$ed_file" --pq-seed-file "$pq_file" capsules

echo "== verify (runtime loader, compiled-in keys, fleet allowlist)"
tool verify capsules

echo "== tar pins (agent/core/tests/zstd_frame_compat.rs): new signatures change each archive's tar"
for c in zstd python3 sha256sum; do
  command -v "$c" >/dev/null || { echo "refused: $c is needed" >&2; exit 2; }
done
pins="$(for f in capsules/*/*.cps; do
  printf '%s %s %s\n' "$f" "$(zstd -dc "$f" | sha256sum | cut -d' ' -f1)" "$(zstd -dc "$f" | wc -c | tr -d ' ')"
done)"
printf '%s\n' "$pins"
PINS="$pins" python3 - <<'PY'
import os, re
p = "agent/core/tests/zstd_frame_compat.rs"
s = open(p).read()
for line in os.environ["PINS"].strip().splitlines():
    path, sha, n = line.split()
    pat = re.compile(r'(\(\s*"' + re.escape(path) + r'",\s*")[0-9a-f]{64}(",\s*)\d+(,\s*\))')
    s, k = pat.subn(lambda m: m.group(1) + sha + m.group(2) + n + m.group(3), s)
    if k != 1:
        raise SystemExit(f"refused: {path} is pinned {k} times in {p}, expected once")
open(p, "w").write(s)
PY

echo "== gate tests (the shipped fleet under the compiled-in keys)"
cargo test --locked -p citrate-agent-core --test zstd_frame_compat --quiet
cargo test --locked -p citrate-agent-core --lib -- capsule:: --quiet
cargo test --locked -p citrate-agent-core --test capsule_pq_sig --quiet
cargo test --locked -p citrate-agent-cli --quiet -- demo
# The sidecar's capsule tests load the shipped fleet. (Its outcome_unknown_tests make a
# directory 0500 and so need a non-root user; CI runs them.)
cargo test --locked -p agent-sidecar --lib --quiet -- capsule_sandbox_tests

echo "== changed files"
changed="$(git status --porcelain --untracked-files=all)"
printf '%s\n' "$changed"
expected="$(find capsules -mindepth 2 -maxdepth 2 -name '*.cps' | wc -l | tr -d ' ')"
count="$(printf '%s\n' "$changed" | grep -c '^ M capsules/[^/]*/[^/]*\.cps$' || true)"
other="$(printf '%s\n' "$changed" | grep -v '^ M capsules/[^/]*/[^/]*\.cps$' \
  | grep -v '^ M agent/core/tests/zstd_frame_compat\.rs$' | grep -c . || true)"
if [ "$other" != "0" ]; then
  echo "refused: files other than capsules/*/*.cps and the zstd_frame_compat.rs tar pins changed" >&2
  exit 1
fi
if [ "$count" != "$expected" ]; then
  echo "refused: $count of $expected archives changed" >&2
  exit 1
fi
echo "OK: $count archives re-signed and verified, tar pins updated. Commit the archives and"
echo "agent/core/tests/zstd_frame_compat.rs together (signed, with Signed-off-by)."

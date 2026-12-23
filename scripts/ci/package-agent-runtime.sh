#!/usr/bin/env bash
# Package only binaries this workflow built; a missing required binary is fatal.
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: package-agent-runtime.sh TARGET_DIR TARGET_TRIPLE tar.gz|zip" >&2
  exit 2
fi
target_dir=$1
target=$2
archive=$3
case "$target" in
  *[!A-Za-z0-9_-]*|'') echo "invalid target triple" >&2; exit 2 ;;
esac
case "$archive" in
  tar.gz|zip) ;;
  *) echo "invalid archive type" >&2; exit 2 ;;
esac

suffix=''
if [[ "$target" == *-windows-* ]]; then suffix='.exe'; fi
stage="citrate-agent-runtime-$target"
mkdir -p dist
mkdir "dist/$stage" # Refuse to reuse a stale staging directory.
for bin in citrate-agent-cli citrate-agent-cron citrate-agent-sidecar; do
  source="$target_dir/$bin$suffix"
  if [[ ! -s "$source" ]]; then
    echo "required release binary missing or empty: $source" >&2
    exit 1
  fi
  cp "$source" "dist/$stage/"
done
cp LICENSE README.md "dist/$stage/"

cd dist
if [[ "$archive" == zip ]]; then
  7z a -tzip "$stage.zip" "$stage/"
else
  tar -czf "$stage.tar.gz" "$stage/"
fi

#!/bin/bash
# Verify that the fetchYarnDeps hash in nix/package.nix matches
# desktop/yarn.lock. The hash is computed with prefetch-yarn-deps from the
# nixpkgs revision pinned in flake.lock, the same tool fetchYarnDeps uses.
# Requires Nix with the nix-command and flakes features; downloads every
# package listed in the lockfile.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_ROOT"

nix_cmd=(nix --extra-experimental-features 'nix-command flakes')

pinned="$(sed -n '/^[[:blank:]]*yarnOfflineCache[[:blank:]]*=[[:blank:]]*fetchYarnDeps[[:blank:]]*{/,/};/s/^[[:blank:]]*hash[[:blank:]]*=[[:blank:]]*"\(sha256-[A-Za-z0-9+/]*=*\)";[[:blank:]]*$/\1/p' nix/package.nix)"
if [ -z "$pinned" ] || [ "$(printf '%s\n' "$pinned" | wc -l)" -ne 1 ]; then
    echo "Could not find exactly one fetchYarnDeps hash in nix/package.nix" >&2
    exit 1
fi

# prefetch-yarn-deps prints the base32 hash on its last non-empty line.
base32="$("${nix_cmd[@]}" shell --inputs-from . nixpkgs#prefetch-yarn-deps \
    -c prefetch-yarn-deps desktop/yarn.lock | awk 'NF { line = $0 } END { print line }')"
if ! [[ "$base32" =~ ^[0-9a-z]{52}$ ]]; then
    echo "prefetch-yarn-deps did not print a sha256 hash" >&2
    exit 1
fi
actual="$("${nix_cmd[@]}" hash convert --hash-algo sha256 --to sri "$base32")"

if [ "$pinned" = "$actual" ]; then
    echo "nix/package.nix matches desktop/yarn.lock ($actual)."
    exit 0
fi

message="The fetchYarnDeps hash in nix/package.nix is out of date. Set it to $actual (currently $pinned)."
if [ "${GITHUB_ACTIONS:-}" = true ]; then
    echo "::error file=nix/package.nix,title=Nix Yarn hash::$message"
fi
echo "$message" >&2
exit 1

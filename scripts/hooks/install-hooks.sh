#!/bin/bash
# Install git hooks for ClamUI development.
#
# Usage: ./scripts/hooks/install-hooks.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# In a linked worktree .git is a file; hooks live in the shared git directory.
GIT_HOOKS_DIR="$(cd "$REPO_ROOT" && cd "$(git rev-parse --git-common-dir)" && pwd)/hooks"

if [ -t 1 ]; then
    GREEN='\033[0;32m'
    BLUE='\033[0;34m'
    NC='\033[0m'
else
    GREEN=''
    BLUE=''
    NC=''
fi

printf "${BLUE}Installing git hooks...${NC}\n"
mkdir -p "$GIT_HOOKS_DIR"

HOOK="$GIT_HOOKS_DIR/pre-commit"
MARKER="# clamui-hook-wrapper"

# Replace earlier installs (symlink or wrapper), back up anything else.
if [ "$(readlink "$HOOK")" = "../../scripts/hooks/pre-commit" ] || grep -qsF "$MARKER" "$HOOK"; then
    rm -f "$HOOK"
elif [ -e "$HOOK" ] || [ -L "$HOOK" ]; then
    printf "  Backing up existing pre-commit hook...\n"
    mv "$HOOK" "$HOOK.backup"
fi

# All worktrees share this directory, so run the hook of the one being committed.
cat >"$HOOK" <<WRAPPER
#!/bin/bash
$MARKER
hook="\$(git rev-parse --show-toplevel)/scripts/hooks/pre-commit"
if [ ! -f "\$hook" ]; then
    echo "pre-commit: \$hook not found, skipping checks" >&2
    exit 0
fi
exec bash "\$hook" "\$@"
WRAPPER
chmod +x "$HOOK"

printf "${GREEN}Installed:${NC} pre-commit hook (Rust formatting and TypeScript checks)\n"
printf "\n${GREEN}Done!${NC} Git hooks installed successfully.\n"

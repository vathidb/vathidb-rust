#!/usr/bin/env bash
# Install a git pre-push hook that runs scripts/check.sh, so failing code can't be pushed.
set -euo pipefail
cd "$(dirname "$0")/.."
# In a worktree .git is a file, and core.hooksPath may point elsewhere: ask git.
hook="$(git rev-parse --git-path hooks)/pre-push"
mkdir -p "$(dirname "$hook")"
printf '#!/usr/bin/env bash\nexec "$(git rev-parse --show-toplevel)/scripts/check.sh"\n' > "$hook"
chmod +x "$hook"
echo "Installed $hook"

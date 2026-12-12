#!/usr/bin/env sh
# Install a pre-push hook that blocks pushes containing customer data.
set -e
hook="$(git rev-parse --git-dir)/hooks/pre-push"
printf '#!/usr/bin/env sh\nexec python3 "$(git rev-parse --show-toplevel)/scripts/check_sensitive.py"\n' > "$hook"
chmod +x "$hook"
echo "pre-push hook installed: $hook"

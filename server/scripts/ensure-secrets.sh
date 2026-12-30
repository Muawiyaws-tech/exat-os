#!/usr/bin/env bash
# Runs in the Cloudflare build after `wrangler deploy`.
# Creates the server keys once, straight inside Cloudflare, so nobody ever sees or types them.
set -euo pipefail
have=$(npx wrangler secret list --format json 2>/dev/null || echo '[]')
for name in PEPPER ENC_KEY; do
  if ! printf '%s' "$have" | grep -q "\"$name\""; then
    if [ "$name" = PEPPER ]; then val=$(node -e "process.stdout.write(require('crypto').randomBytes(32).toString('hex'))"); else val=$(node -e "process.stdout.write(require('crypto').randomBytes(32).toString('base64'))"); fi
    printf '%s' "$val" | npx wrangler secret put "$name" >/dev/null
    echo "created $name"
  else
    echo "$name already set"
  fi
done

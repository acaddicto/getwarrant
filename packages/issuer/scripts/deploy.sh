#!/bin/sh
# Deploy the issuer edge function from this working tree.
#
#   npm run deploy            (needs `supabase login` once on this machine)
#
# The function imports @getwarrant/core. The core sources are copied next to the function for the upload, so what
# runs is exactly what is in this checkout and nothing is fetched from GitHub at deploy time.
set -eu
cd "$(dirname "$0")/.."
REF="${SUPABASE_PROJECT_REF:-vvnvwrefyrrapjhmpajr}"
FN=supabase/functions/warrant
SHARED=supabase/functions/_shared/core

rm -rf "$SHARED"
mkdir -p "$SHARED"
cp ../core/src/*.ts "$SHARED/"

# Type-check against the same sources before anything is uploaded.
npm run check

cp "$FN/deno.json" "$FN/deno.json.pinned"
trap 'mv "$FN/deno.json.pinned" "$FN/deno.json"; rm -rf supabase/functions/_shared' EXIT
sed 's#"@getwarrant/core": "[^"]*"#"@getwarrant/core": "../_shared/core/index.ts"#' "$FN/deno.json.pinned" > "$FN/deno.json"

supabase functions deploy warrant --project-ref "$REF" --no-verify-jwt --use-api
echo "deployed warrant to $REF from $(git rev-parse --short HEAD 2>/dev/null || echo 'no git')$(git diff --quiet 2>/dev/null || echo ' + uncommitted changes')"

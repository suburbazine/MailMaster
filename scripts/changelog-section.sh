#!/usr/bin/env bash
#
# Print one version's section of CHANGELOG.md, and fail if there is not one.
#
# Used by the release workflow BEFORE anything is built or signed, so a tag
# with no changelog entry stops at the first job rather than after signing.
#
#   usage: scripts/changelog-section.sh v0.1.6 [CHANGELOG.md]
#
set -euo pipefail

tag="${1:?usage: changelog-section.sh <tag> [file]}"
file="${2:-CHANGELOG.md}"
version="${tag#v}"

if [ ! -f "$file" ]; then
  echo "changelog: $file does not exist" >&2
  exit 1
fi

section=$(
  awk -v want="$version" '
    /^## / {
      line = substr($0, 4)
      sub(/^\[/, "", line)
      v = line
      sub(/\].*$/, "", v)
      sub(/[[:space:]].*$/, "", v)
      sub(/\]$/, "", v)
      if (v == want) { inside = 1; next }
      if (inside) { exit }
      next
    }
    inside { print }
  ' "$file"
)

section=$(printf '%s\n' "$section" | sed -e '/./,$!d' | sed -e :a -e '/^\n*$/{$d;N;};/\n$/ba')

if [ -z "$section" ]; then
  {
    echo "changelog: $file has no section for $version."
    echo
    echo "Add one before tagging. The heading must be '## [$version] - <date>'"
    echo "or '## $version - <date>'. Sections present:"
    grep -E '^## ' "$file" | sed 's/^/  /' || true
  } >&2
  exit 1
fi

printf '%s\n' "$section"

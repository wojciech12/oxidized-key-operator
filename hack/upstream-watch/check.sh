#!/usr/bin/env bash
# Prints, as Markdown, what upstream changed under operator/ from the pinned release to NEW, and
# nothing when it changed nothing. Usage: check.sh NEW [OLD]
set -euo pipefail

here=$(dirname "$0")
new=$1
old=${2:-$(cat "$here/release")}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Blobless: the whole history, so that the two releases can be compared, and file contents only as
# the diff reads them.
git clone --quiet --filter=blob:none --no-checkout https://github.com/keycloak/keycloak "$work/keycloak"
upstream() { git -C "$work/keycloak" "$@"; }

upstream diff --name-status --no-renames "$old" "$new" -- operator/ >"$work/changes"
[ -s "$work/changes" ] || exit 0

{
  echo "Upstream changed \`operator/\` from $old to $new: <https://github.com/keycloak/keycloak/compare/$old...$new>"
  printf '\n## Files we port\n\n'
  awk 'NR == FNR { if ($1 !~ /^#/) module[$1] = $2; next }
       $2 in module { print "- " $1 " `" $2 "`, our `" module[$2] "`"; n++ }
       END { if (!n) print "None." }' "$here/file-map" "$work/changes"
  printf '\n## Other files\n\n'
  awk 'NR == FNR { module[$1] = $2; next }
       !($2 in module) { print "- " $1 " `" $2 "`"; n++ }
       END { if (!n) print "None." }' "$here/file-map" "$work/changes"
  printf '\n## Diff of the files we port\n\n~~~~diff\n'
  awk '!/^#/ { print $1 }' "$here/file-map" | xargs git -C "$work/keycloak" diff "$old" "$new" --
  echo '~~~~'
} >"$work/report"

# An issue body holds 65,536 characters.
awk '{ size += length($0) + 1 }
     size > 60000 { print "~~~~\n\nCut here. Read the rest at the link above."; exit }
     { print }' "$work/report"

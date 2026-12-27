#!/usr/bin/env bash
# Prints a warning annotation for each floor that is lower than on the base branch.
#
#   .github/floor-changes.sh <base commit>
#
# The gates read the floors from the change they test, so a change that lowers one
# passes them. Whether it may is for the review to decide; this puts it where a review
# sees it. A lower floor therefore does not fail the script. A base it cannot read does.
set -euo pipefail

base=${1:?usage: $0 <base commit>}
cd "$(dirname "$0")/.."
git rev-parse --verify --quiet "$base^{commit}" >/dev/null || {
  echo "::error::$base is not a commit of this checkout; the floors were compared with nothing"
  exit 1
}

for file in {,internal/sqltest/,redisstore/}.{coverage,mutation}-floor; do
  # A file that is new has no floor to lower.
  git cat-file -e "$base:$file" 2>/dev/null || continue
  old=$(git show "$base:$file")
  new=''
  [ ! -f "$file" ] || new=$(<"$file")
  # `none` and a line that is gone gate nothing. The first line of a package counts:
  # the gates refuse a second one.
  awk -v file="$file" '
    /^[[:space:]]*(#|$)/ { next }
    FNR == NR { if (!($1 in now)) now[$1] = $2; next }
    $2 == "none" { next }
    !($1 in now) { print "::warning file=" file "::" $1 ": the floor of " $2 " is gone"; next }
    now[$1] == "none" || now[$1] + 0 < $2 + 0 {
      print "::warning file=" file "::" $1 ": the floor falls from " $2 " to " now[$1]
    }
  ' <(printf '%s\n' "$new") <(printf '%s\n' "$old")
done

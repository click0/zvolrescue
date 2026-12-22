#!/bin/bash
# packaging/release-check.sh TAG COMMIT — whether COMMIT may be released
# as TAG (docs/RELEASING.md, steps 1 and 2): its version and its sections
# of both changelogs are the tag's, it is on main, CI is green on it, and
# so is the full check — every published image, the held-out ones too, and
# the matrix on every system's kernel. `release.yml` asks before it sets a
# new tag; every reason against is printed, and any is exit 1.
#
# Reads the repository it is run in (origin/main fetched, whole history)
# and, through `gh api`, the workflow runs of $GITHUB_REPOSITORY.
set -euo pipefail
tag=${1:?usage: release-check.sh TAG COMMIT}
repo=${GITHUB_REPOSITORY:-click0/zvolrescue}
sha=$(git rev-parse --verify "${2:?usage: release-check.sh TAG COMMIT}^{commit}")
bad=0
no() { echo "::error::$*"; bad=1; }

if ! [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
  no "$tag is not vX.Y.Z"
fi
v=${tag#v}
git merge-base --is-ancestor "$sha" origin/main || no "$sha is not on main"

# Each file is read whole before it is searched: a reader that stops at
# what it wanted ends `git show` with SIGPIPE, and under `pipefail` this.
cargo=$(git show "$sha:Cargo.toml")
at=$(sed -n 's/^version = "\(.*\)"$/\1/p' <<< "$cargo" | sed -n 1p)
[ "$at" = "$v" ] || no "Cargo.toml at ${sha:0:7} is version $at, not $v"
for f in CHANGELOG.md CHANGELOG.uk.md; do
  # Its section, up to the next one: a lead line, which names the
  # release, and something under a heading.
  text=$(git show "$sha:$f")
  section=$(awk -v want="## v$v " '
    /^## / { p = index($0, want) == 1; next } p { print }' <<< "$text")
  grep -q '^\*\*' <<< "$section" && grep -q '^### ' <<< "$section" ||
    no "$f has no '## v$v — date' section with a lead line and entries"
done

runs() { # WORKFLOW — the ids of its successful runs on the commit
  gh api "repos/$repo/actions/workflows/$1/runs?head_sha=$sha&status=success&per_page=100" \
    --jq '.workflow_runs[].id'
}
ci=$(runs ci.yml)
if [ -n "$ci" ]; then echo "CI is green on ${sha:0:7}: run ${ci%%$'\n'*}"
else no "no green run of CI on ${sha:0:7}"; fi

# The same workflow runs parts of the check between releases: the run
# that counts is the one that did all of it.
whole=
for id in $(runs realworld.yml); do
  jobs=$(gh api "repos/$repo/actions/runs/$id/jobs?per_page=100" \
    --jq '.jobs[] | select(.conclusion == "success") | .name')
  missing=
  for part in '(image-v1)' '(golden-v2)' '(sat-scale-v1)' '(sat-large-v1)' \
              'Ubuntu ' 'Debian ' 'FreeBSD ' 'mfsBSD '; do
    grep -qF -- "$part" <<< "$jobs" || missing="$missing $part"
  done
  if [ -z "$missing" ]; then whole=$id; break; fi
  echo "run $id of realworld.yml is not the full check: no$missing"
done
if [ -n "$whole" ]; then echo "the full check is green on ${sha:0:7}: run $whole"
else no "no green full check on ${sha:0:7}: realworld.yml with only: published-held-out ubuntu debian freebsd mfsbsd"; fi

[ "$bad" = 0 ] || exit 1
echo "${sha:0:7} may be released as $tag"

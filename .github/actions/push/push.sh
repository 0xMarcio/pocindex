#!/usr/bin/env bash
# Commit PATHS as MESSAGE and push to main. Several workflows write to main, so
# a rejected push is replayed on top of what landed first.
set -euo pipefail

read -r -d '' -a files <<< "$PATHS" || true
git config user.name CVE-BOT
git config user.email bot@pocindex.io
git add --all -- "${files[@]}"
if git diff --cached --quiet; then
  echo "Nothing changed"
  exit 0
fi
git commit --quiet -m "$MESSAGE $(date -u +'%F %H:%M')"

# A push can arrive and still report an error.
arrived() {
  [ "$(git ls-remote origin refs/heads/main | cut -f1)" = "$(git rev-parse HEAD)" ]
}

for attempt in 1 2 3; do
  if git push origin HEAD:main || arrived; then
    {
      echo "pushed=true"
      echo "target_sha=$(git rev-parse HEAD)"
    } >> "$GITHUB_OUTPUT"
    exit 0
  fi
  echo "Attempt $attempt did not get through; putting the commit on top of main"
  if git fetch --unshallow origin main 2>/dev/null || git fetch origin main; then
    git rebase FETCH_HEAD || { git rebase --abort; exit 1; }
  fi
done
exit 1

#!/usr/bin/env bash
# Checks that the files shared across the five SigComply repos are identical
# and that no repo has a CLAUDE.md (Claude Code would read it instead of
# AGENTS.md). If the folder above the repos has its own .claude/, checks that
# its settings and pointers match too. Run from any of the repos, with the
# other four checked out next to it:
# bash .claude/skills/cross-repo-testing/check-shared-files.sh
# Prints OK, or every difference, and exits 1.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
parent="$(dirname "$here")"
repos=(sigcomply-cli sigcomply sigcomply-evidence-spa
  sigcomply-cli-testing-project-github sigcomply-cli-testing-project-gitlab)
reference="$parent/${repos[0]}"
status=0

for repo in "${repos[@]}"; do
  if [ ! -d "$parent/$repo/.claude" ]; then
    echo "missing: $parent/$repo (check out all five repos side by side)"
    status=1
  fi
done
[ "$status" -eq 0 ] || exit 1

# The shared set is what each repo's .gitignore allow-list commits under
# .claude/: README.md, settings.json, agents/, skills/.
shared_files() {
  (cd "$1" && find .claude/README.md .claude/settings.json .claude/agents .claude/skills \
    -type f ! -name '.DS_Store' | LC_ALL=C sort)
}

expected="$(shared_files "$reference")"
for repo in "${repos[@]:1}"; do
  actual="$(shared_files "$parent/$repo")"
  if [ "$actual" != "$expected" ]; then
    echo "file list differs: $repo vs ${repos[0]}"
    # No process substitution: /dev/fd is unreadable in Claude Code's sandbox.
    printf '%s\n' "$expected" | grep -vxF -e "$actual" | sed 's/^/  missing: /'
    printf '%s\n' "$actual" | grep -vxF -e "$expected" | sed 's/^/  extra: /'
    status=1
  fi
  while IFS= read -r f; do
    if [ -f "$parent/$repo/$f" ] && ! cmp -s "$reference/$f" "$parent/$repo/$f"; then
      echo "differs: $repo/$f"
      status=1
    fi
  done <<<"$expected"
done

if ! cmp -s "$parent/sigcomply/docs/CMUX_BROWSER.md" "$parent/sigcomply-evidence-spa/docs/CMUX_BROWSER.md"; then
  echo "differs: docs/CMUX_BROWSER.md (sigcomply vs sigcomply-evidence-spa)"
  status=1
fi

# The folder above the repos, when it is set up for sessions started there
# (.claude/README.md, "Sessions started above the repos").
frontmatter() {
  awk '/^---$/ { n++ } { print } n == 2 { exit }' "$1"
}
if [ -d "$parent/.claude" ]; then
  if ! cmp -s "$reference/.claude/settings.json" "$parent/.claude/settings.json"; then
    echo "missing or differs: $parent/.claude/settings.json (vs ${repos[0]}/.claude/settings.json)"
    status=1
  fi
  # Each skill and subagent there is a pointer: the same frontmatter, and a
  # body that names the full file in the reference repo.
  while IFS= read -r f; do
    if [ ! -f "$parent/$f" ]; then
      echo "missing pointer: $parent/$f"
      status=1
    elif [ "$(frontmatter "$parent/$f")" != "$(frontmatter "$reference/$f")" ]; then
      echo "frontmatter differs: $parent/$f (vs ${repos[0]}/$f)"
      status=1
    elif ! grep -qF "$reference/$f" "$parent/$f"; then
      echo "pointer doesn't name $reference/$f: $parent/$f"
      status=1
    fi
  done <<<"$(printf '%s\n' "$expected" | grep -E '^\.claude/(agents/[^/]+\.md|skills/[^/]+/SKILL\.md)$')"
  while IFS= read -r f; do
    if [ -n "$f" ] && [ ! -f "$reference/$f" ]; then
      echo "pointer to nothing: $parent/$f"
      status=1
    fi
  done <<<"$(cd "$parent" && find .claude/agents .claude/skills -type f -name '*.md' 2>/dev/null)"
fi

# A CLAUDE.md in a repo, its .claude/ folder, or any folder above the repos.
for repo in "${repos[@]}"; do
  for f in CLAUDE.md CLAUDE.local.md .claude/CLAUDE.md; do
    if [ -e "$parent/$repo/$f" ]; then
      echo "forbidden: $repo/$f (AGENTS.md is the only instruction file)"
      status=1
    fi
  done
done
# ~/.claude/CLAUDE.md is the user's own global file, not a project file.
dir="$parent"
while [ "$dir" != "/" ]; do
  for f in CLAUDE.md CLAUDE.local.md .claude/CLAUDE.md; do
    [ "$dir/$f" = "$HOME/.claude/CLAUDE.md" ] && continue
    if [ -e "$dir/$f" ]; then
      echo "forbidden: $dir/$f (Claude Code would read it instead of AGENTS.md)"
      status=1
    fi
  done
  dir="$(dirname "$dir")"
done

[ "$status" -eq 0 ] && echo OK
exit "$status"

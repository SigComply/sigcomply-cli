# Agent skills and subagents

These files define how AI coding agents work in this repo. `AGENTS.md` at the repo root is the
entry point and says when each one is used.

| Path | What it is |
|---|---|
| `skills/task-workflow/` | The lifecycle of every change: research, plan, review, tests, code, docs, verification, reviews, push |
| `skills/self-review/` | Multi-lens review of unpushed commits, with task context |
| `skills/adversarial-review/` | Review by a subagent with no task context, then triage of its findings |
| `skills/review-security/` | Security lens |
| `skills/review-testing/` | Testing lens |
| `skills/review-performance/` | Performance lens |
| `skills/writing-docs/` | Plain-language rules for customer-facing and internal docs; docs lens |
| `skills/cross-repo-testing/` | How the five repos test the product together: test layers per repo, tiers, contracts, test-account credentials and isolation, the checklist for adding a service integration; `check-shared-files.sh` checks that this shared set is identical in all five repos |
| `skills/ops-check/` | Read-only health check of every repo's scheduled and `main` runs, production and the live site; triage, and which repo owns the fix |
| `skills/security-maintenance/` | Scanner alerts, dependency updates, leaked secrets and private vulnerability reports |
| `agents/lens-reviewer.md` | Read-only subagent that reviews through one lens |
| `agents/finding-verifier.md` | Read-only subagent that tries to refute a finding |
| `agents/adversarial-reviewer.md` | Read-only subagent that reviews commits with no task context |
| `settings.json` | Deny rules for force pushes and hook bypasses (`--no-verify`, `-n`), with the flag anywhere in the command, and for commands that would print a test-account secret (`sops decrypt`, `sops -d`, `sops edit`, `sops exec-env`, `sops exec-file`, `security find-generic-password`, `pbpaste`). Best effort: other spellings (`git -c`, env vars, a script) get past them; the rules in `AGENTS.md`, `test-accounts/README.md` and the git hooks are the real controls. |

Skills are plain Markdown. Claude Code loads them automatically; other agents can read
`skills/<name>/SKILL.md` directly.

## Instruction files (Claude Code)

`AGENTS.md` is the only instruction file; there is no `CLAUDE.md`. Claude Code reads `AGENTS.md`
natively from v2.1.277 (every session type from v2.1.281). Personal, machine-local instructions go
in the gitignored `AGENTS.local.md`, which `AGENTS.md` imports with `@AGENTS.local.md`; Claude Code
never reads that file on its own.

- Don't add a `CLAUDE.md`, `.claude/CLAUDE.md` or `CLAUDE.local.md` in the repo or in any folder
  above it. With the default **Project instructions** setting, any one of them makes Claude Code
  read it instead of `AGENTS.md`, with no warning. If you need one, set **Project instructions** to
  `claude-md-and-agents-md` in `/config`.
- `AGENTS.md` doesn't load when that setting is `claude-md` or `managed-only`, or when the
  built-in AGENTS.md plugin is disabled. It can also fail to load in the first session right after
  upgrading from v2.1.276 or earlier.
- To check, run `/memory` and look for this repo's `AGENTS.md` in the list.

## Sessions started above the repos

A session started in the folder that holds all five repos loads that folder's settings, not a
repo's. Claude Code loads no skills, subagents or deny rules from a subfolder at launch, and with
its sandbox on it doesn't load nested skills later either. So that folder needs its own `.claude/`:

- `settings.json`: a copy of this repo's `settings.json`, so the deny rules apply there too.
- `skills/<name>/SKILL.md` and `agents/<name>.md`, one per shared skill and subagent. Each is a
  pointer: the same frontmatter as the file here, and a body that tells Claude to read that file in
  one of the repos by its absolute path. The text lives in one place, so only a changed name,
  description or other frontmatter has to be copied.

`check-shared-files.sh` compares the settings and the pointers when that folder has a `.claude/`.
Don't rely on `permissions.additionalDirectories` for this: it doesn't load skills from a folder
inside the one you started in. After a change, run `/skills` and look for `task-workflow`, and
`/agents` for `lens-reviewer`.

## Keeping these files healthy

- After a new Claude model or a large change here, run `/doctor prompt-audit`. It looks for
  instructions written for older models, dead references and rules that contradict each other.
  Plain `/doctor` checks the installation and the settings. Test a proposed cut before you keep it.
- Facts about a repo go in that repo's `AGENTS.md`, or in a doc it points to when only some tasks
  need them.

## Shared across repos

Everything listed above is identical in all five SigComply repos (`sigcomply`, `sigcomply-cli`,
`sigcomply-evidence-spa`, `sigcomply-cli-testing-project-github`,
`sigcomply-cli-testing-project-gitlab`). Repo-specific rules belong in `AGENTS.md` and the repo
workflow doc, never in these files. When you change one of these files, make the same change in
the other four repos in the same task, then run
`bash .claude/skills/cross-repo-testing/check-shared-files.sh` with all five repos checked out
side by side; it must print `OK`.

Personal settings go in `settings.local.json`, which the repo `.gitignore` excludes.

## Third-party material

- `skills/writing-docs/references/ai-tells.md` is vendored from
  [blader/humanizer](https://github.com/blader/humanizer) (MIT, see
  `skills/writing-docs/references/LICENSE-humanizer`).
- Other skills credit the sources they adapt at the end of each `SKILL.md`.

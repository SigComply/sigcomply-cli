---
name: ops-check
description: Checks whether everything SigComply runs is healthy - scheduled and main-branch workflows in all five repos, the production dashboard, the live evidence site, security alerts and waiting dependency updates - then triages what is red, routes each problem to the repo that owns it and fixes it through task-workflow. Use after a deploy or release, when asked how things are or what needs attention, when a scheduled run or production looks broken, and as the prompt for a recurring check.
argument-hint: "[quick | full] [repo ...], default full, all repos"
---

# Operations check

No workflow opens an issue when it fails, so a red scheduled run waits until someone looks. This
check is how someone looks.

- **Quick**: step 1 for the named repos, plus the production checks in step 2 if one of them
  deploys or releases. Use it after a push.
- **Full**: every step, every repo. Use it on request and on a schedule.

Checking is read-only. Don't re-run, dispatch, merge, dismiss or roll back anything while you are
still finding out what is wrong.

## 1. Workflow runs

Run each command on its own, not in a script or a pipe: in a sandboxed session `gh` and `glab`
may work only as plain commands.

For each GitHub repo (`sigcomply-cli`, `sigcomply`, `sigcomply-evidence-spa`,
`sigcomply-cli-testing-project-github`), the newest scheduled run of each workflow and how many
have run since the last success:

```sh
gh run list -R SigComply/<repo> --event schedule -L 300 --json workflowName,conclusion,createdAt,url --jq 'group_by(.workflowName)|map(sort_by(.createdAt)|reverse)|.[]|[.[0].workflowName,.[0].conclusion,.[0].createdAt,((map(.conclusion)|index("success"))//length),.[0].url]|@tsv'
```

The newest runs on `main`:

```sh
gh run list -R SigComply/<repo> -b main -L 20
```

The GitLab repo, scheduled runs first, then all:

```sh
glab ci list -R sigcomply/sigcomply-cli-testing-project-gitlab --source schedule --per-page 5
glab ci list -R sigcomply/sigcomply-cli-testing-project-gitlab --per-page 5
```

Read the result with these in mind:

- **Red** means the newest run failed. If a later push run of the same workflow passed on `main`,
  the problem may already be fixed: say so, and confirm it with the next scheduled run.
- **Missing** is as bad as red. Compare the newest date with the workflow's `cron:` line. GitHub
  starts scheduled runs hours late and drops some, so call a daily run missing after two days, a
  weekly one after eight, and an hourly one after a day. GitHub also turns schedules off
  in a public repo with no activity for 60 days; `gh workflow list -R SigComply/<repo> --all` shows
  that. A name with old runs and no workflow file was deleted or renamed: ignore it.
- **Skipped** is healthy where the repo's docs say so, for example a gate that already passed on
  the same release, or a tier whose switch is off.

## 2. Production

Follow "Operations" in each repo's workflow doc. It has the commands and what healthy looks like.
Change into the repo before you run them, as its own command:

- `sigcomply`: the deployed commit, the health endpoint, new errors, slow pages, error logs.
- `sigcomply-evidence-spa`: the live site and the CLI release its catalogs came from.
- `sigcomply-cli`: the release marked latest is the one the last releasing push cut, and no
  prerelease is stuck waiting for a gate.

If a check can't run here (no token, no docs for a private repo), report it as not checked. Never
report it as healthy.

## 3. Security alerts and updates

Run "Find" in the `security-maintenance` skill. Here you only count and date what is open.

## 4. Triage

For each red or missing item, read the log of the failed step (`gh run view <id> -R <repo>
--log-failed`, `glab ci trace`) and find the first failure, since later ones often follow from it.
Then decide which repo owns the fix:

| What failed | Look first in |
|---|---|
| A cross-repo golden, the catalog, periods or envelopes | the contract's owner, usually `sigcomply-cli` |
| A vendor API changed shape (spec drift, live tier) | `sigcomply-cli`, the source for that vendor |
| Submission, read-back, 401 or 403 in an E2E run | `sigcomply`, then the project settings in the E2E repo |
| The generated customer workflow changed shape | the E2E repos' harness |
| An audit or scanner found a new advisory | that repo, through `security-maintenance` |
| Expired token, budget stop, disabled account, a changed account setting | the owner; say which one and what it blocks |

Each repo's "Operations" section maps its own error messages in more detail.

One failure can turn several repos red. Group them by cause, and fix the cause once.

If the log shows an outage or a timeout with no change on our side, re-run it once. If it fails
again, it is not a flake. Ask the human before you re-run an E2E gate or pipeline, the live tier, a
release run that dispatches them, or the cassette refresh: they write to production or cost money.

## 5. Fix

- A confirmed defect goes through the `task-workflow` skill, starting at "Debugging". A red `main`,
  a broken production page and a failed gate come first, then security, then everything else.
- When the user asked only for a check, or this is a scheduled run nobody is watching, stop at the
  report unless you were told to fix what you find.
- What the repo's docs reserve for the owner (production data, credentials, paid runs, rollbacks)
  stays with the owner. Prepare the exact command and say why it is needed.
- When a problem went unnoticed because this check doesn't cover it, add the check to that repo's
  "Operations" section in the same task.

## 6. Report

Lead with the verdict: healthy, or what needs attention, most urgent first. For each problem: what
is broken, since when, who is affected, the cause (or "cause unknown" and what you ruled out), the
repo, and what you did or what the owner must do. Then one line listing what was healthy, and one
listing what you could not check.

## Running it regularly

- In an open session: `/loop 24h /ops-check full`. It ends with the session.
- Unattended: a cloud task made with `/schedule`, one that clones the repos and is told to report
  only. It has no access to this machine's tokens, so it covers step 1 and public pages, not
  production logs. Creating one is the owner's decision.

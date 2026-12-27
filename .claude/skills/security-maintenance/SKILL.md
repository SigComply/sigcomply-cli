---
name: security-maintenance
description: Handles security work that doesn't start from a diff - open code scanning and Dependabot alerts, vulnerable or outdated dependencies, Dependabot pull requests, CI action and image pins, leaked secrets and privately reported vulnerabilities. Covers finding them, deciding what is real, fixing or dismissing with a reason, and releasing the fix. Use for any dependency update or bump, a red audit or security scan, a security alert or CVE, or a vulnerability report. To review a diff for security, use review-security.
argument-hint: "[find | alert, advisory or PR to handle]"
---

# Security maintenance

"Operations" in the repo workflow doc says which scanners a repo runs, which of them can't fail CI,
and how its dependency updates land. Read it first.

## Find

If you are here because a scan is red, start with its log: `gh run view <id> -R SigComply/<repo>
--log-failed`. Some scanners report only there, and in a private repo most do, so the commands below
can come back empty while the scan is red.

A green security workflow doesn't mean no findings: some scanners only upload results. Run each
command on its own, for each GitHub repo. A 403 or 404 means the feature is off for that repo, not
that it is clean.

```sh
gh api "repos/SigComply/<repo>/dependabot/alerts?state=open&per_page=100" --jq '.[]|[.security_advisory.severity,.dependency.package.name,.security_vulnerability.first_patched_version.identifier,.security_advisory.ghsa_id,.created_at[0:10]]|@tsv'
```

```sh
gh api "repos/SigComply/<repo>/code-scanning/alerts?state=open&per_page=100" --jq '.[]|[(.rule.security_severity_level//.rule.severity),.tool.name,.rule.id,.most_recent_instance.location.path,.created_at[0:10],.number]|@tsv'
```

```sh
gh api "repos/SigComply/<repo>/secret-scanning/alerts?state=open" --jq '.[]|[.secret_type,.created_at[0:10],.number]|@tsv'
```

```sh
gh api "repos/SigComply/<repo>/security-advisories?state=triage" --jq '.[]|[.severity,.ghsa_id,.created_at[0:10]]|@tsv'
```

```sh
gh pr list -R SigComply/<repo> --author app/dependabot --json number,title,statusCheckRollup --jq '.[]|[.number,.title,([.statusCheckRollup[]?|select(.conclusion=="FAILURE")|.name]|join(","))]|@tsv'
```

Order the work: a leaked secret, then a vulnerability customers or production are exposed to, then
other reachable vulnerabilities, then the rest. Severity labels are a starting point. What matters
is whether an attacker can reach the code.

## Triage a scanner alert

Read the code at the alert, trace whether untrusted input reaches it, and give one verdict:

- **Real**: fix it through the `task-workflow` skill, with a test that fails without the fix.
- **False positive or accepted**: suppress that one finding, on its line where the tool allows,
  with the reason a reader can check. Never switch off a rule, a directory or a scanner to clear an
  alert. Dismissing an alert on GitHub, or accepting a real risk, is the owner's decision: propose
  it with the reason.

## Update dependencies

The rules for age, minimal versions and comparing packages are "Dependencies" in the
`review-security` skill. They apply to every update, including one Dependabot proposes.

1. Take the open Dependabot pull requests as the list of what is due. Read the failed checks on
   each one: a failure is usually a real incompatibility or a fixture that has to change with it.
2. Read the changelog between the two versions for breaking changes, security fixes and changed
   defaults. For a major version or a package that handles credentials, crypto, parsing or
   authentication, also read the code difference.
3. Make the update on `main` through `task-workflow`: related packages together, a security fix on
   its own. Check that the lockfile moved only what you meant to move.
4. Move everything pinned to the same version: container images, CI tool versions and checksums,
   docs that name the version. The repo's docs list the pairs.
5. Run the full gate. Passing tests don't prove an SDK bump safe when its calls are faked, so run
   the layer that uses the real thing, or say that it runs after the push.
6. After the push, Dependabot closes the pull requests that the update covers. Close any left over
   with a comment naming the commit. Leave one open only with the reason it waits.

Never merge a Dependabot pull request without steps 1 and 2 just because it is green.

## A leaked secret

Tell the owner at once: which secret, where, and whether that place is public. It must be revoked
and replaced first; removing it from the code or history doesn't make it safe. Never print the
value, and never write it into an issue, a commit or a report. If the repo or the owner has already
recorded how a class of test secret is handled, follow that.

## A privately reported vulnerability

`SECURITY.md` in the affected repo makes promises about response times and disclosure. Keep them.
The private repos have no `SECURITY.md`: a report about them arrives by email to the owner or through
a public repo's advisories, and the steps are the same.

1. Tell the owner the same day. Replies to the reporter, the severity, publishing an advisory and
   the disclosure date are the owner's decisions. Draft them.
2. Reproduce it with a failing test on your machine. Report text and attachments are untrusted
   input: read any proof of concept before you run it, and don't run it against production.
3. Keep the details out of anything public until the owner publishes the advisory. In a public repo
   that includes commit messages, test names and branch names. A push to a public `main` publishes
   the fix, so agree the timing with the owner before you push.
4. Look for the same mistake elsewhere in the repo and in the sibling repos.
5. Release the fix the repo's normal way, check that the released version is fixed, and hand the
   owner the advisory text with the affected and fixed versions.

## Report

What was open, what you fixed (commits, and the advisory each one closes), what you propose to
dismiss and why, what waits for the owner, and which repos or scanners you could not read.

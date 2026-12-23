# SigComply CLI documentation

The `sigcomply` CLI runs in your GitHub Actions or GitLab CI pipeline, checks your cloud and SaaS
configuration against SOC 2 and ISO 27001 policies, checks that the documents you upload are on
file, and signs the evidence into storage you own. New to
it? Start with the [Quickstart](quickstart.md).

## Tutorials

| Page | What you do |
|---|---|
| [Quickstart](quickstart.md) | Run a first check on your machine with no cloud account, add one document and verify the signed evidence |
| [Run SigComply in CI](getting-started.md) | Move the project to CI with a bucket vault, AWS OIDC and, optionally, the SigComply dashboard |

## How-to guides

| Guide | Task |
|---|---|
| [Install](guides/install.md) | Install the CLI, pin a version, verify the download |
| [Configure sources](guides/configure-sources.md) | Add AWS, GCP, Azure, GitHub, GitLab, Okta, Google Workspace, Microsoft Entra ID or on-premises Active Directory with read-only credentials |
| [Identity roster](guides/identity-roster.md) | Check every system's accounts and cloud IAM grants against the directory that lists your people |
| [CI on GitHub](guides/ci-github.md) | Set up the scaffolded GitHub Actions workflows and AWS OIDC |
| [CI on GitLab](guides/ci-gitlab.md) | Set up the scaffolded `.gitlab-ci.yml`, pipeline schedules and AWS OIDC |
| [Manual evidence](guides/manual-evidence.md) | Upload documents to the right folder, and build declaration PDFs with the Evidence SPA |
| [Vendor and third-party risk](guides/vendor-risk.md) | Declare your vendors and collect assurance documents per vendor |
| [ISMS clauses and the SoA](guides/isms-clauses.md) | Cover ISO 27001's clause 4-10 requirements and generate the Statement of Applicability |
| [Cloud dashboard](guides/cloud-dashboard.md) | Connect a repository to the SigComply dashboard and invite your auditor |
| [Verify evidence](guides/verify-evidence.md) | Check signatures with `sigcomply report` and the `/verify` page |
| [Troubleshooting](guides/troubleshooting.md) | Fix common errors |

## Reference

| Page | Contents |
|---|---|
| [Commands](reference/commands.md) | Commands, flags, exit codes, framework resolution |
| [Configuration](configuration.md) | Every `.sigcomply.yaml` key, environment variables, storage backends |
| [Sources](reference/sources.md) | Per-source config keys, credentials, permissions and evidence types |
| [Frameworks](reference/frameworks.md) | Framework IDs, policy and control counts, ISO 27001 control prefixes |
| [Changelog](../CHANGELOG.md) | Changes per release |

## Explanation

| Page | Topic |
|---|---|
| [How SigComply works](how-it-works.md) | What one run does, what leaves your pipeline, what the signatures prove, what the dashboard adds |
| [Concepts](concepts.md) | For auditors and reviewers: what SigComply doesn't do, the two evidence flows, how policies find sources, the limits of the signatures and the score |
| [SECURITY.md](../SECURITY.md) | Threat model and how to report a vulnerability |

## For AI agents

| Page | Purpose |
|---|---|
| [For AI agents](for-ai-agents.md) | Runbook for an agent setting up a customer repository, with an `AGENTS.md` template |
| [llms.txt](../llms.txt) | Index of these docs for language models |

Contributors: [ARCHITECTURE.md](../ARCHITECTURE.md) and [architecture/](architecture/) describe
the internals.

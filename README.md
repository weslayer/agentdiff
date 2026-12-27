# agentdiff

Shows what your Claude Managed Agents could newly do if a Terraform plan were applied.

```
### `anthropic_beta_agent.support`

**⚠ Wider access**
- `bash`: `always_ask` → `always_allow` (runs without asking)
- MCP server `crm`: now connects to `https://mcp.other.example` instead of `https://mcp.example.com`
```

It only reads the plan. It needs no Anthropic credentials and changes nothing.

**Early release.** Environment changes have been tested against a live Anthropic account.
Agent changes have only been tested on offline plans made with the real provider. Start
with `fail: false`, and please open an issue if a report looks wrong.

## GitHub Actions

Add the last step to the job that already runs your plan:

```yaml
on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]

permissions:
  contents: read
  pull-requests: write
  # plus whatever your own plan needs, such as id-token: write

jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      # ... your checkout, terraform init, and:
      - run: terraform plan -out=plan.out
      - uses: weslayer/agentdiff@v0.2.0
        with:
          plan: plan.out
          fail: false # only comment; remove this to enforce
```

It comments when access gets wider or can't be determined, and keeps that one comment up to
date. Without `fail: false`, the check also fails.

| Input | Default | |
|---|---|---|
| `plan` | required | Saved plan, or `terraform show -json` output ending in `.json`. Relative to `working-directory` |
| `working-directory` | `.` | Where Terraform was initialised |
| `fail` | `true` | `false` only comments, which is a good way to start |
| `approval-label` | `agent-access-approved` | Empty turns approvals off |
| `github-token` | the job's token | Needs `pull-requests: write` |

**To approve a change,** create the label once in your repository, then add it to the pull
request after reading the comment. If anything
in the reported agents or environments changes afterwards, including text the report leaves
out such as the prompt, the label is removed and the check fails again.

- **The label is a convenience, not a security control.** Anyone who can add labels can
  approve, including the author. To require a second person, use CODEOWNERS and branch
  protection.
- With several Terraform directories, give each its own `approval-label`. A shared label is
  removed as soon as one of the reports changes.
- Pull requests from forks get no secrets and a read-only token, so your plan will usually
  fail before this step. If it doesn't, there is a job summary but no comment or approval.
- Outside pull requests, including in a merge queue, it writes the job summary and doesn't
  enforce anything.
- The runner needs Go, which GitHub's own runners have. OpenTofu works too.

## Command line

Run `go install github.com/weslayer/agentdiff@latest`, or download a binary from the releases
page, check it against `SHA256SUMS`, and rename it. On Windows, rename
`agentdiff_windows_amd64.exe` to `agentdiff.exe` and run it as `.\agentdiff.exe`.

```
terraform plan -out=plan.out
terraform show -json plan.out | agentdiff
```

You can also pass a JSON file: `agentdiff plan.json`. It prints Markdown. With `-fail`, it exits 2 when access gets wider or can't be
determined. It exits 1 on bad input.

## What it checks

Tool approval policies, web domain limits, custom tool inputs, MCP servers, skills,
subagents, AWS role, and environment network access. Model, system prompt and package
changes are noted, but don't fail.

Terraform hides MCP server addresses as `(sensitive value)`. This shows the host, so you can
see when an agent is pointed at a different server.

It reads `anthropic_beta_agent` and `anthropic_beta_environment`, and has been tested with
providers 0.1.0 and 0.5.1. Settings and Anthropic resource types that it doesn't know are
flagged, not ignored.

When a deployment, subagent or skill reference only follows an edit in the same plan, that is
noted but doesn't fail.

## Limits

- For deployments, vault credentials, tunnels and Bedrock agents, it only names the fields
  that changed. Skills, vaults and memory stores are noted the same way, but don't fail.
- Organization resources, such as workspaces, service accounts, federation, RBAC and spend
  limits, are ignored.
- Betas, inference region and deletion protection aren't reported.
- Provider 0.1.0 can reset a tool policy without showing it in the plan, so nothing that reads
  the plan can catch that. Upgrading to 0.2.0 or later fixes it.
- Jobs that use the same directory and plan name share one comment. Give each its own plan
  name.
- It can't judge whether a prompt or model change makes an agent behave worse.
- It prints only the scheme and host of MCP URLs. Plan JSON itself holds secrets in plain
  text, so don't upload it as a CI artifact.
- "No changes found" means none in the settings above, not that the plan is safe.

## Development

`go test ./...` and `bash action_test.sh` (needs jq). `testdata/*.json` came from the real
provider (0.5.1), run offline with a dummy key. The update plan starts from a handmade
state file.

To release: update the version in the example above, then push a tag such as `v0.2.0`. That
builds the binaries.

## License

Apache-2.0. See [LICENSE](LICENSE).

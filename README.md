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
    types: [opened, synchronize, reopened, labeled]

permissions:
  contents: read
  pull-requests: write

jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      # ... your checkout, terraform init, and:
      - run: terraform plan -out=plan.out
      - uses: weslayer/agentdiff@v0.1.0
        with:
          plan: plan.out
```

It keeps one comment on the pull request up to date. The check fails when access gets
wider or can't be determined.

| Input | Default | |
|---|---|---|
| `plan` | required | Saved plan, or `terraform show -json` output ending in `.json` |
| `working-directory` | `.` | Where Terraform was initialised |
| `fail` | `true` | `false` only comments, which is a good way to start |
| `approval-label` | `agent-access-approved` | Empty turns approvals off |
| `github-token` | the job's token | Needs `pull-requests: write` |

**To approve a change,** create the label once in your repository, then add it to the pull
request after reading the comment. It approves only the report in that comment. If the
report changes, the label is removed and the check fails again.

- Anyone who can add labels can approve, including the author. To require a second person,
  use branch protection reviews as well.
- Pull requests from forks get a read-only token, so they get the job summary but no
  comment, and can't be approved by label.
- Outside pull requests it writes the job summary and doesn't enforce anything.
- The runner needs Go, which GitHub's own runners have. OpenTofu works too.

## Command line

Download a binary from the releases page, or `go install github.com/weslayer/agentdiff@latest`.

```
terraform plan -out=plan.out
terraform show -json plan.out | agentdiff
```

It prints Markdown. With `-fail`, it exits 2 when access gets wider or can't be
determined. It exits 1 on bad input.

## What it checks

Tool approval policies, web domain limits, MCP servers, skills, subagents, AWS role, and
environment network access. Model and system prompt changes are noted, but don't fail.

It reads `anthropic_beta_agent` and `anthropic_beta_environment`, provider 0.2.0 or later.

## Limits

- Bedrock agents are flagged as unsupported, not analysed.
- Deployments, vault credentials, memory stores, packages and other resources are ignored.
- It can't judge whether a prompt or model change makes an agent behave worse.
- It prints only the scheme and host of MCP URLs. Plan JSON itself holds secrets in plain
  text, so don't upload it as a CI artifact.
- "No changes found" means none in the settings above, not that the plan is safe.

## Development

`go test ./...` and `bash action_test.sh` (needs jq). `testdata/*.json` came from the real
provider (0.5.1), run offline with a dummy key. The update plan starts from a handmade
state file.

To release: update the version in the example above, then push a tag such as `v0.1.0`. That
builds the binaries.

## License

Apache-2.0. See [LICENSE](LICENSE).

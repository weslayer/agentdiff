# agentdiff

Shows what your Claude Managed Agents could newly do if a Terraform plan were applied.

```
go build .
terraform plan -out=plan.out
terraform show -json plan.out | ./agentdiff
```

It prints Markdown, ready for a pull request comment. With `-fail`, it exits 2 when
access gets wider or can't be determined. It exits 1 on bad input.

**Checks:** tool approval policies, web domain limits, MCP servers, skills, subagents,
AWS role, environment network access. Model and system prompt changes are noted.

**Reads:** `anthropic_beta_agent` and `anthropic_beta_environment`, provider 0.2.0 or later.

## Limits

- Bedrock agents are flagged as unsupported, not analysed.
- Deployments, vault credentials, memory stores, packages and other resources are ignored.
- It can't judge whether a prompt or model change makes an agent behave worse.
- It prints only the scheme and host of MCP URLs. Plan JSON itself holds secrets in plain
  text, so don't upload it as a public CI artifact.
- "No changes found" means none in the settings above, not that the plan is safe.

`testdata/*.json` came from the real provider (0.5.1), run offline with a dummy key.
The update plan starts from a handmade state file.

## License

Apache-2.0. See [LICENSE](LICENSE).

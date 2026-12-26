package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type obj = map[string]any

func set(k string) obj { return obj{k: obj{}} }

func planJSON(t *testing.T, typ string, change obj) string {
	t.Helper()
	b, err := json.Marshal(obj{"format_version": "1.2", "planned_values": obj{}, "resource_changes": []any{
		obj{"address": typ + ".x", "mode": "managed", "type": typ, "change": change}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func run(t *testing.T, in string) (string, bool) {
	t.Helper()
	r, err := analyze(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	render(&out, r)
	return out.String(), needsAttention(r)
}

func update(b, a, unk any) obj {
	return obj{"actions": []string{"update"}, "before": b, "after": a, "after_unknown": unk}
}

// The testdata plans were written by the real provider (0.5.1).
func TestRealPlans(t *testing.T) {
	for file, want := range map[string][]string{
		"create": {"`bash`: off → `always_ask`", "new connection to `https://mcp.example.com`", "can now reach `api.example.com`"},
		"update": {"`bash`: `always_ask` → `always_allow`", "now connects to `https://mcp.other.example` instead of `https://mcp.example.com`",
			"system prompt: changed (1 → 2 lines)", "can now reach `files.example.com`"},
	} {
		b, err := os.ReadFile("testdata/" + file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		out, attention := run(t, string(b))
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: missing %q in:\n%s", file, w, out)
			}
		}
		if strings.Contains(out, "SECRET") || !attention || strings.Contains(out, "Can't tell") {
			t.Errorf("%s: leaked a secret, missed wider access, or was needlessly unsure:\n%s", file, out)
		}
	}
}

func TestChanges(t *testing.T) {
	toolset := func(body obj) obj { return obj{"tools": []any{obj{"agent_toolset_20260401": body}}} }
	bash := func(cfg obj) obj { return toolset(obj{"configs": []any{obj{"bash": cfg}}}) }
	policy := func(p string) obj { return obj{"permission_policy": set(p)} }
	fetch := func(cfg obj) obj { return toolset(obj{"configs": []any{obj{"web_fetch": cfg}}}) }
	mcp := func(cfgs ...any) obj {
		return obj{"tools": []any{obj{"mcp_toolset": obj{"mcp_server_name": "s", "configs": cfgs}}}}
	}
	netw := func(n obj) obj { return obj{"config": obj{"cloud": obj{"networking": n}}} }
	limited := func(h ...any) obj { return netw(obj{"limited": obj{"allowed_hosts": h}}) }
	role := func(arn string) obj { return obj{"execution_identity": obj{"aws_role": obj{"role_arn": arn}}} }
	const agent, env = "anthropic_beta_agent", "anthropic_beta_environment"

	for _, c := range []struct {
		name, typ    string
		before, aftr obj
		unknown      any
		want         string
		attention    bool
	}{
		{"dropping a policy loosens to the default", agent, bash(policy("always_ask")), bash(obj{}), nil, "`bash`: `always_ask` → `always_allow`", true},
		{"tightening passes", agent, bash(policy("auto")), bash(policy("always_ask")), nil, "**Narrower access**", false},
		{"tool turned off", agent, bash(obj{}), bash(obj{"enabled": false}), nil, "→ off", false},
		{"unknown policy", agent, bash(policy("always_ask")), toolset(obj{"configs": []any{obj{"bash": obj{}}}}),
			toolset(obj{"configs": []any{obj{"bash": obj{"permission_policy": true}}}}), "Can't tell", true},
		{"unrecognised policy", agent, bash(policy("always_ask")), bash(policy("yolo")), nil, "Can't tell", true},
		{"unrecognised toolset", agent, obj{}, obj{"tools": []any{set("agent_toolset_2099")}}, nil, "Can't tell", true},
		{"left-out configs use the defaults", agent, bash(policy("always_ask")), toolset(obj{}),
			obj{"tools": []any{obj{"agent_toolset_20260401": obj{"configs": true}}}}, "`bash`: `always_ask` → `always_allow`", true},
		{"MCP tool vs its server default", agent, mcp(), mcp(obj{"name": "del", "permission_policy": set("always_allow")}), nil, "tool `del`: `always_ask` → `always_allow`", true},
		{"allowlist removed", agent, fetch(obj{"allowed_domains": []any{"a.com"}}), fetch(obj{}), nil, "no longer limited", true},
		{"subdomain already allowed", agent, fetch(obj{"allowed_domains": []any{"a.com"}}), fetch(obj{"allowed_domains": []any{"a.com", "x.a.com"}}), nil, "No agent", false},
		{"unblocked domain", agent, fetch(obj{"blocked_domains": []any{"b.com"}}), fetch(obj{}), nil, "no longer fully blocks `b.com`", true},
		{"skill added", agent, obj{}, obj{"skills": []any{obj{"custom": obj{"skill_id": "sk"}}}}, nil, "skill `sk`: added", true},
		{"multiagent defaults", agent, obj{}, obj{"multiagent": obj{"multiagent_20261001": obj{}}}, nil, "starting subagents", true},
		{"role gained", agent, obj{"execution_identity": set("service_account")}, role("r1"), nil, "now runs as AWS role `r1`", true},
		{"role swapped", agent, role("r1"), role("r2"), nil, "Can't tell", true},
		{"network opened", env, limited("a.com"), netw(set("unrestricted")), nil, "can reach any host", true},
		{"network closed", env, netw(set("unrestricted")), limited("a.com"), nil, "**Narrower access**", false},
		{"unknown host", env, limited("a.com"), limited("a.com", nil), obj{"config": obj{"cloud": obj{"networking": obj{"limited": obj{"allowed_hosts": []any{false, true}}}}}}, "Can't tell", true},
		{"bedrock is flagged", "anthropic_beta_bedrock_agent", obj{}, obj{"name": "n"}, nil, "not supported", true},
		{"no change", agent, bash(policy("always_ask")), bash(policy("always_ask")), nil, "No agent", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, attention := run(t, planJSON(t, c.typ, update(c.before, c.aftr, c.unknown)))
			if !strings.Contains(out, c.want) || attention != c.attention {
				t.Errorf("want %q, attention=%v; got attention=%v:\n%s", c.want, c.attention, attention, out)
			}
		})
	}
}

// Approvals are tied to a hash of the report.
func TestSamePlanSameReport(t *testing.T) {
	b, err := os.ReadFile("testdata/create.json")
	if err != nil {
		t.Fatal(err)
	}
	first, _ := run(t, string(b))
	for i := 0; i < 200; i++ {
		if again, _ := run(t, string(b)); again != first {
			t.Fatalf("report changed between runs:\n%s\n%s", first, again)
		}
	}
}

func TestOutputIsSafe(t *testing.T) {
	ch := update(obj{}, obj{"skills": []any{obj{"custom": obj{"skill_id": "hidden"}}, obj{"custom": obj{"skill_id": "a`\n# @team"}}}}, nil)
	ch["after_sensitive"] = obj{"skills": []any{obj{"custom": obj{"skill_id": true}}}}
	out, _ := run(t, planJSON(t, "anthropic_beta_agent", ch))
	if strings.Contains(out, "hidden") || !strings.Contains(out, "(sensitive)") || !strings.Contains(out, "`a__# @team`") {
		t.Error(out)
	}
}

func TestRejectsBadInput(t *testing.T) {
	for _, in := range []string{"", "{}", `{"format_version":"1.0","values":{}}`, `{"format_version":"2.0","planned_values":{}}`,
		`{"format_version":"1.2","planned_values":{},"errored":true}`} {
		if _, err := analyze(strings.NewReader(in)); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
	if _, err := analyze(strings.NewReader("\xef\xbb\xbf" + `{"format_version":"1.2","planned_values":{}}`)); err != nil {
		t.Error("rejected a BOM:", err)
	}
}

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
	sub := func(v int) obj {
		return obj{"multiagent": obj{"coordinator": obj{"agents": []any{obj{"agent": obj{"id": "a", "version": v}}}}}}
	}
	text := func(p string) obj { return bash(obj{"permission_policy": p}) }
	with := func(o obj, k string, v any) obj { o[k] = v; return o }
	skill := func(v string) obj { return obj{"skills": []any{obj{"custom": obj{"skill_id": "s", "version": v}}}} }
	server := func(u string) obj { return obj{"mcp_servers": []any{obj{"url": obj{"name": "s", "url": u}}}} }
	custom := func(schema string) obj {
		return obj{"tools": []any{obj{"custom": obj{"name": "c", "input_schema": schema}}}}
	}
	search := func(k, v string) obj {
		return toolset(obj{"configs": []any{obj{"web_search": obj{k: []any{v}}}}})
	}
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
		{"bedrock is flagged", "anthropic_beta_bedrock_agent", obj{"tools": "a"}, obj{"tools": "b"}, nil, "not analysed", true},
		{"subagent version", agent, sub(1), sub(7), nil, "version `1` → `7`", true},
		{"skill version", agent, skill("1"), skill("2"), nil, "version `1` → `2`", true},
		{"MCP path", agent, server("https://m.com/mcp/readonly"), server("https://m.com/mcp/"), nil, "different path", true},
		{"MCP query", agent, server("https://m.com/mcp?read_only=true"), server("https://m.com/mcp?read_only=false"), nil, "Can't tell", true},
		{"MCP username", agent, server("https://ro@m.com/mcp"), server("https://admin@m.com/mcp"), nil, "Can't tell", true},
		{"MCP password rotation", agent, server("https://u:a@m.com/mcp"), server("https://u:b@m.com/mcp"), nil, "password changed", false},
		{"0.1.0 string policy", agent, text("always_ask"), text("always_allow"), nil, "`bash`: `always_ask` → `always_allow`", true},
		{"0.1.0 prompt edit", agent, with(text("always_ask"), "system", "a"), with(text("always_ask"), "system", "b"), nil, "system prompt: changed", false},
		{"new agent field", agent, obj{}, obj{"computer_use": obj{"on": true}}, nil, "setting `computer_use`: changed", true},
		{"new environment field", env, limited("a.com"), netw(obj{"limited": obj{"allowed_hosts": []any{"a.com"}, "allow_private_ips": true}}), nil, "doesn't know it", true},
		{"new read-only field", agent, obj{"seen_at": "1"}, obj{"seen_at": "1"}, obj{"seen_at": true}, "is new to agentdiff", false},
		{"metadata is free-form", agent, obj{"metadata": obj{"a": "1"}}, obj{"metadata": obj{"b": "2"}}, nil, "No agent", false},
		{"look-alike domain path", agent, search("allowed_domains", "a.com"), search("allowed_domains", "evil.com/x.a.com"), nil, "can now use `evil.com/x.a.com`", true},
		{"search narrowed to a path", agent, search("allowed_domains", "a.com"), search("allowed_domains", "a.com/blog"), nil, "**Narrower access**", false},
		{"computed tool settings", agent, toolset(obj{"default_config": obj{"enabled": false}, "configs": []any{}}), toolset(obj{"default_config": obj{"enabled": false}}),
			obj{"tools": []any{obj{"agent_toolset_20260401": obj{"configs": true}}}}, "Can't tell", true},
		{"tool set twice", agent, bash(policy("always_ask")), toolset(obj{"configs": []any{obj{"bash": policy("always_allow")}, obj{"bash": policy("always_ask")}}}), nil, "Can't tell", true},
		{"environment shared", env, obj{"scope": "account"}, obj{"scope": "organization"}, nil, "more people can use it", true},
		{"model as object", agent, obj{"model": obj{"id": obj{}}}, obj{"model": obj{"id": obj{"a": 1}}}, nil, "Can't tell", true},
		{"custom tool schema", agent, custom("{}"), custom(`{"a":1}`), nil, "accepts different input", true},
		{"blocked search path", agent, search("blocked_domains", "a.com/private"), search("allowed_domains", "a.com"), nil, "no longer fully blocks", true},
		{"role dropped", agent, role("r1"), obj{"execution_identity": set("service_account")}, nil, "Can't tell", true},
		{"wildcard host narrowed", env, limited("*.a.com"), limited("x.a.com"), nil, "**Narrower access**", false},
		{"host is not a wildcard", env, limited("a.com"), limited("x.a.com"), nil, "can now reach `x.a.com`", true},
		{"package added", env, limited(), obj{"config": obj{"cloud": obj{"networking": set("limited"), "packages": obj{"pip": []any{"p"}}}}}, nil, "pip package `p`: will be installed", false},
		{"deployment is flagged", "anthropic_beta_deployment", obj{"environment_id": "a"}, obj{"environment_id": "b"}, nil, "`environment_id`: changed", true},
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
	for i := 0; i < 25; i++ {
		if again, _ := run(t, string(b)); again != first {
			t.Fatalf("report changed between runs:\n%s\n%s", first, again)
		}
	}
}

// An approval must not survive a change the report only summarises or omits.
func TestFingerprint(t *testing.T) {
	report := func(prompt, url, note string) string {
		out, _ := run(t, planJSON(t, "anthropic_beta_agent", update(obj{"system": "x"},
			obj{"system": prompt, "metadata": obj{"note": note}, "skills": []any{obj{"custom": obj{"skill_id": "s"}}},
				"mcp_servers": []any{obj{"url": obj{"name": "m", "url": url}}}}, nil)))
		return out
	}
	const u = "https://u:pw@m.com/a?token=1"
	base := report("Always ask.", u, "")
	for name, other := range map[string]string{
		"prompt":   report("Never ask.", u, ""),
		"path":     report("Always ask.", "https://u:pw@m.com/b?token=1", ""),
		"query":    report("Always ask.", "https://u:pw@m.com/a?token=2", ""),
		"password": report("Always ask.", "https://u:other@m.com/a?token=1", ""),
		"unlisted": report("Always ask.", u, "changed"),
	} {
		if other == base {
			t.Errorf("%s change gives the same report", name)
		}
	}
}

// An agent edit shouldn't also fail for everything that follows its version.
func TestFollowsVersion(t *testing.T) {
	plan := func(version any, unk any) string {
		dep := func(v any) obj { return obj{"id": "d", "agent": obj{"agent": obj{"id": "a", "version": v}}} }
		b, _ := json.Marshal(obj{"format_version": "1.2", "planned_values": obj{}, "resource_changes": []any{
			obj{"address": "agent.a", "mode": "managed", "type": "anthropic_beta_agent", "change": update(obj{"id": "a", "system": "x"}, obj{"id": "a", "system": "y"}, nil)},
			obj{"address": "dep.d", "mode": "managed", "type": "anthropic_beta_deployment", "change": update(dep(1), dep(version), unk)}}})
		return string(b)
	}
	out, attention := run(t, plan(nil, obj{"agent": obj{"agent": obj{"version": true}}}))
	if attention || !strings.Contains(out, "follows the change to `agent.a`") {
		t.Error(out)
	}
	if out, attention = run(t, plan(7, nil)); !attention {
		t.Error("pinned to another version, but passed:", out)
	}
}

func TestUnknownType(t *testing.T) {
	for provider, want := range map[string]bool{"registry.terraform.io/anthropics/anthropic": true, "registry.terraform.io/other/anthropic": false} {
		in := strings.Replace(planJSON(t, "anthropic_beta_agent_v2", update(obj{"a": 1}, obj{"a": 2}, nil)), `"mode"`, `"provider_name":"`+provider+`","mode"`, 1)
		if out, attention := run(t, in); attention != want {
			t.Errorf("%s: %s", provider, out)
		}
	}
}

func TestReadsUTF16(t *testing.T) {
	in := []byte{0xff, 0xfe}
	for _, c := range []byte(`{"format_version":"1.2","planned_values":{}}`) {
		in = append(in, c, 0)
	}
	if _, err := analyze(bytes.NewReader(in)); err != nil {
		t.Error(err)
	}
}

func TestSensitiveHostIsHidden(t *testing.T) {
	hosts := func(h any) obj {
		return obj{"config": obj{"cloud": obj{"networking": obj{"limited": obj{"allowed_hosts": []any{h}}}}}}
	}
	ch := update(hosts("a.com"), hosts("Secret.Internal"), nil)
	ch["after_sensitive"] = hosts(true)
	if out, _ := run(t, planJSON(t, "anthropic_beta_environment", ch)); strings.Contains(strings.ToLower(out), "secret.internal") {
		t.Error(out)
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
		`{"format_version":"1.2","planned_values":{},"errored":true}`,
		`{"format_version":"1.2","planned_values":{},"deferred_changes":[{}]}`} {
		if _, err := analyze(strings.NewReader(in)); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
	if _, err := analyze(strings.NewReader("\xef\xbb\xbf" + `{"format_version":"1.2","planned_values":{}}`)); err != nil {
		t.Error("rejected a BOM:", err)
	}
}

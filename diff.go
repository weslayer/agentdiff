package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"sort"
	"strings"
)

// unknown marks a value Terraform only learns during apply.
type unknown struct{}

func (unknown) MarshalJSON() ([]byte, error) { return []byte(`{"unknown":true}`), nil }

const untilApply = "not known until apply"

func isUnknown(v any) bool { _, ok := v.(unknown); return ok }

// overlayUnknown puts unknown{} wherever after_unknown is true.
func overlayUnknown(v, unk any) any {
	switch u := unk.(type) {
	case bool:
		if u {
			return unknown{}
		}
	case map[string]any:
		m, _ := v.(map[string]any)
		out := map[string]any{}
		for k, x := range m {
			out[k] = x
		}
		for k, x := range u {
			if merged := overlayUnknown(out[k], x); merged != nil {
				out[k] = merged
			}
		}
		if v == nil && len(out) == 0 {
			return nil
		}
		return out
	case []any:
		l, _ := v.([]any)
		if v == nil && len(u) == 0 {
			return nil
		}
		out := append([]any{}, l...)
		for i, x := range u {
			if i >= len(out) {
				out = append(out, nil)
			}
			out[i] = overlayUnknown(out[i], x)
		}
		return out
	}
	return v
}

// get walks nested objects. An unknown parent makes the child unknown.
func get(v any, path ...string) any {
	for _, k := range path {
		if isUnknown(v) {
			return v
		}
		m, _ := v.(map[string]any)
		v = m[k]
	}
	return v
}

// choice names the one key set in a `{ always_ask = {} }` style object:
// "" when nothing is set, "?" when it is unknown or not a shape we know.
// Provider 0.1.0 writes some of these as plain strings.
func choice(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	m, ok := v.(map[string]any)
	if !ok { // includes unknown{}
		return "?"
	}
	found := ""
	for k, x := range m {
		if x == nil {
			continue
		}
		if isUnknown(x) || found != "" {
			return "?"
		}
		found = k
	}
	return found
}

// list returns the items, and false if the list or any item is unknown.
func list(v any) ([]any, bool) {
	if v == nil {
		return nil, true
	}
	l, ok := v.([]any)
	for _, x := range l {
		if isUnknown(x) {
			return nil, false
		}
	}
	return l, ok
}

func stringSet(v any) (map[string]bool, bool) {
	l, ok := list(v)
	out := map[string]bool{}
	for _, x := range l {
		out[strings.ToLower(fmt.Sprint(x))] = true // hosts, domains and package names
	}
	return out, ok
}

func keys[V any](ms ...map[string]V) []string {
	seen := map[string]bool{}
	for _, m := range ms {
		for k := range m {
			seen[k] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type differ struct {
	create   bool
	changed  map[string]string // IDs of agents and skills updated by this plan → address
	redact   map[string]bool
	findings []finding
}

func (d *differ) add(s severity, subject, change string) {
	d.findings = append(d.findings, finding{s, subject, change})
}

// markSensitive remembers values marked sensitive, so q never prints them.
func (d *differ) markSensitive(v, sens any) {
	switch x := v.(type) {
	case string:
		if sens == true && x != "" {
			d.redact[x] = true
			d.redact[strings.ToLower(x)] = true // stringSet lowercases
		}
	case map[string]any:
		m, _ := sens.(map[string]any)
		for k, y := range x {
			if sens == true {
				d.markSensitive(y, true)
			} else {
				d.markSensitive(y, m[k])
			}
		}
	case []any:
		l, _ := sens.([]any)
		for i, y := range x {
			if sens == true {
				d.markSensitive(y, true)
			} else if i < len(l) {
				d.markSensitive(y, l[i])
			}
		}
	}
}

// q quotes a value from the plan for Markdown.
func (d *differ) q(v any) string {
	if isUnknown(v) {
		return "(" + untilApply + ")"
	}
	s := fmt.Sprint(v)
	if d.redact[s] {
		return "(sensitive)"
	}
	return codeSpan(s)
}

// codeSpan stops plan text from breaking out into the PR comment.
func codeSpan(s string) string {
	return "`" + strings.Map(func(r rune) rune {
		if r == '`' || r < ' ' || r == 0x7f {
			return '_'
		}
		return r
	}, s) + "`"
}

// fingerprint covers everything in a change, including what the report leaves
// out, such as prompt text and MCP tokens. Approvals depend on it. It isn't
// published as is: see slowHash.
func fingerprint(before, after any) string {
	b, _ := json.Marshal([]any{before, after})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// slowHash makes it slow to guess a weak token from the published value.
func slowHash(b []byte) string {
	sum := sha256.Sum256(b)
	for i := 0; i < 50_000; i++ {
		sum = sha256.Sum256(sum[:])
	}
	return fmt.Sprintf("%x", sum)
}

// ---- fields this version doesn't know ----

//go:embed known_fields.txt
var knownFieldsFile string

// knownFields lists every agent and environment field in providers 0.1.0 and
// 0.5.1, so that a newer provider's fields are flagged instead of ignored.
var knownFields = func() map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Fields(knownFieldsFile) {
		out[f] = true
	}
	return out
}()

// unknownFields collects the values of unfamiliar fields by path.
func unknownFields(v any, path string, out map[string][]any) {
	switch x := v.(type) {
	case []any:
		for _, y := range x {
			unknownFields(y, path, out)
		}
	case map[string]any:
		if strings.HasSuffix(path, ".metadata") { // free-form keys
			return
		}
		for _, k := range keys(x) {
			p := path + "." + k
			if knownFields[p] {
				unknownFields(x[k], p, out)
			} else if x[k] != nil {
				out[p] = append(out[p], x[k])
			}
		}
	}
}

func (d *differ) newFields(kind string, before, after any) {
	b, a := map[string][]any{}, map[string][]any{}
	unknownFields(before, kind, b)
	unknownFields(after, kind, a)
	for _, p := range keys(b, a) {
		if reflect.DeepEqual(b[p], a[p]) {
			continue
		}
		name := codeSpan(strings.TrimPrefix(p, kind+"."))
		computed := true // new read-only fields plan as unknown on every change
		for _, v := range a[p] {
			computed = computed && isUnknown(v)
		}
		if computed && len(a[p]) > 0 {
			d.add(review, "setting "+name, "is new to agentdiff and "+untilApply)
		} else {
			d.add(unsure, "setting "+name, "changed, but this version of agentdiff doesn't know it")
		}
	}
}

// ---- resources that aren't compared in detail ----

// harmless fields can't change what an agent can reach. The rest of these are
// set by the server.
var harmless = map[string]bool{"name": true, "display_name": true, "description": true, "metadata": true,
	"deletion_protection": true, "id": true, "status": true, "paused_reason": true, "version": true,
	"created_at": true, "updated_at": true, "archived_at": true, "latest_version_id": true}

// fields names what changed in a resource agentdiff doesn't analyse.
func (d *differ) fields(sev severity) func(before, after any) {
	return func(before, after any) {
		if d.create {
			d.add(sev, "resource", "new, but not analysed by agentdiff")
			return
		}
		b, _ := before.(map[string]any)
		a, _ := after.(map[string]any)
		for _, k := range keys(b, a) {
			if harmless[k] || reflect.DeepEqual(b[k], a[k]) {
				continue
			}
			d.add(sev, codeSpan(k), "changed, but not analysed by agentdiff")
		}
	}
}

func (d *differ) deployment(before, after any) {
	b, _ := before.(map[string]any)
	a, okA := after.(map[string]any)
	if d.create || b == nil || !okA {
		d.add(unsure, "resource", "new, but not analysed by agentdiff")
		return
	}
	rest := func(m map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range m {
			switch k {
			case "agent", "initial_events": // handled below
			case "schedule":
				if v != nil { // leave out the run times the server fills in
					v = []any{get(v, "cron", "expression"), get(v, "cron", "timezone")}
				}
				out[k] = v
			default:
				out[k] = v
			}
		}
		return out
	}
	d.fields(unsure)(rest(b), rest(a))
	if !reflect.DeepEqual(b["initial_events"], a["initial_events"]) {
		d.add(review, "starting message", "changed")
	}
	if same(b["agent"], a["agent"]) {
		return
	}
	agent := func(m map[string]any) (any, any) {
		return get(m["agent"], "agent", "id"), get(m["agent"], "agent", "version")
	}
	idB, vB := agent(b)
	idA, vA := agent(a)
	if _, isStr := idA.(string); !isStr || !same(idB, idA) {
		d.add(unsure, "agent", d.q(idB)+" → "+d.q(idA)+"; compare what each can do")
	} else if !same(vB, vA) {
		d.versionChange("agent "+d.q(idA), idA, vB, vA)
	}
}

// same compares plan values. Unlike ==, it doesn't panic on objects.
func same(a, b any) bool { return reflect.DeepEqual(a, b) }

// ---- agents ----

// level orders tool policies from least to most access.
type level int

const (
	off level = iota
	ask
	auto
	allow
	levelUnknown level = -1
)

func (l level) String() string {
	switch l {
	case off:
		return "off"
	case ask:
		return "`always_ask`"
	case auto:
		return "`auto`"
	case allow:
		return "`always_allow` (runs without asking)"
	}
	return untilApply
}

// toolLevel applies the provider's rules: the tool's own setting, then the
// toolset's default_config, then the built-in default.
func toolLevel(cfg, def any, fallback level) level {
	enabled := get(cfg, "enabled")
	if enabled == nil {
		enabled = get(def, "enabled")
	}
	if enabled == false {
		return off
	}
	// Left out, enabled plans as unknown. Assume true: it's the default, and
	// the widest it can turn out to be.
	policy := choice(get(cfg, "permission_policy"))
	if policy == "" {
		policy = choice(get(def, "permission_policy"))
	}
	switch policy {
	case "":
		return fallback
	case "always_ask":
		return ask
	case "auto":
		return auto
	case "always_allow":
		return allow
	}
	return levelUnknown
}

var builtins = []string{"bash", "edit", "glob", "grep", "read", "web_fetch", "web_search", "write"}

// tool identifies one tool. For MCP, name "" is the server's default.
type tool struct{ kind, server, name string }

type toolset struct {
	levels map[tool]level
	web    map[string]any // settings of web_fetch and web_search
	custom map[string]any // custom tool definitions
	vague  []tool         // toolsets whose per-tool settings are unknown
	def    level          // the built-in toolset's default
}

func (t toolset) level(k tool) level {
	if l, ok := t.levels[k]; ok {
		return l
	}
	if k.kind == "mcp" { // a tool not listed follows its server's default
		return t.levels[tool{"mcp", k.server, ""}]
	}
	return off
}

// parseTools returns false if any part it depends on is unknown or unfamiliar.
func parseTools(v any) (toolset, bool) {
	seen := map[tool]bool{}
	repeated := func(k tool) bool { // which one wins isn't ours to guess
		was := seen[k]
		seen[k] = true
		return was
	}
	t := toolset{levels: map[tool]level{}, web: map[string]any{}, custom: map[string]any{}}
	items, ok := list(v)
	if !ok {
		return t, false
	}
	for _, item := range items {
		kind := choice(item)
		body := get(item, kind)
		def := get(body, "default_config")
		rawConfigs := get(body, "configs")
		vague := isUnknown(rawConfigs) // how a left-out configs plans
		if vague {
			rawConfigs = nil
		}
		configs, ok := list(rawConfigs)
		if !ok {
			return t, false
		}
		switch kind {
		case "agent_toolset_20260401":
			if repeated(tool{kind: "builtin"}) {
				return t, false
			}
			if vague {
				t.vague = append(t.vague, tool{kind: "builtin"})
				t.def = toolLevel(nil, def, allow)
			}
			byName := map[string]any{}
			for _, c := range configs {
				name := choice(c)
				if name == "?" || (name != "" && repeated(tool{"builtin", "", name})) {
					return t, false
				}
				byName[name] = get(c, name)
			}
			for _, name := range builtins {
				t.levels[tool{"builtin", "", name}] = toolLevel(byName[name], def, allow)
				delete(byName, name)
			}
			for name, c := range byName { // built-in tools newer than this list
				if name != "" {
					t.levels[tool{"builtin", "", name}] = toolLevel(c, def, allow)
				}
			}
			for _, c := range configs {
				if name := choice(c); strings.HasPrefix(name, "web_") {
					t.web[name] = get(c, name)
				}
			}
		case "mcp_toolset":
			server, ok := get(body, "mcp_server_name").(string)
			if !ok {
				return t, false
			}
			if repeated(tool{"mcp", server, ""}) {
				return t, false
			}
			t.levels[tool{"mcp", server, ""}] = toolLevel(nil, def, ask)
			if vague {
				t.vague = append(t.vague, tool{kind: "mcp", server: server})
			}
			for _, c := range configs {
				name, ok := get(c, "name").(string)
				if !ok || repeated(tool{"mcp", server, name}) {
					return t, false
				}
				t.levels[tool{"mcp", server, name}] = toolLevel(c, def, ask)
			}
		case "custom":
			name, ok := get(body, "name").(string)
			if !ok || repeated(tool{"custom", "", name}) {
				return t, false
			}
			t.levels[tool{"custom", "", name}] = toolLevel(body, nil, allow)
			t.custom[name] = body
		default:
			return t, false
		}
	}
	return t, true
}

func (d *differ) agent(before, after any) {
	d.newFields("agent", before, after)
	d.tools(get(before, "tools"), get(after, "tools"))
	d.mcpServers(get(before, "mcp_servers"), get(after, "mcp_servers"))
	d.skills(get(before, "skills"), get(after, "skills"))
	d.multiagent(get(before, "multiagent"), get(after, "multiagent"))
	d.identity(get(before, "execution_identity"), get(after, "execution_identity"))
	if d.create {
		return
	}
	if b, a := get(before, "model", "id"), get(after, "model", "id"); !same(b, a) {
		d.add(review, "model", d.q(b)+" → "+d.q(a))
	}
	if b, a := get(before, "system"), get(after, "system"); !same(b, a) {
		if isUnknown(a) {
			d.add(review, "system prompt", untilApply)
		} else {
			d.add(review, "system prompt", fmt.Sprintf("changed (%d → %d lines)", lines(b), lines(a)))
		}
	}
}

func lines(v any) int {
	s, _ := v.(string)
	if s == "" {
		return 0
	}
	return strings.Count(strings.TrimRight(s, "\n"), "\n") + 1
}

func (d *differ) tools(before, after any) {
	if same(before, after) {
		return
	}
	b, okB := parseTools(before)
	a, okA := parseTools(after)
	if !okB || !okA {
		d.add(unsure, "tools", "some tool settings are "+untilApply+" or not recognised")
		return
	}
	// Sorted, because approvals depend on the same plan giving the same report.
	all := make([]tool, 0, len(b.levels)+len(a.levels))
	for k := range b.levels {
		all = append(all, k)
	}
	for k := range a.levels {
		if _, dup := b.levels[k]; !dup {
			all = append(all, k)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		x, y := all[i], all[j]
		if x.kind != y.kind {
			return x.kind < y.kind
		}
		if x.server != y.server {
			return x.server < y.server
		}
		return x.name < y.name
	})
	for _, k := range all {
		subject := d.q(k.name)
		switch {
		case k.kind == "custom":
			subject = "custom tool " + subject
		case k.kind == "mcp" && k.name == "":
			subject = "MCP " + d.q(k.server) + " (every tool without its own setting)"
		case k.kind == "mcp":
			subject = "MCP " + d.q(k.server) + " tool " + subject
		}
		lb, la := b.level(k), a.level(k)
		change := fmt.Sprintf("%s → %s", lb, la)
		switch {
		case lb == la && la != levelUnknown:
		case lb == levelUnknown || la == levelUnknown:
			d.add(unsure, subject, change)
		case la > lb:
			d.add(wider, subject, change)
		default:
			d.add(narrower, subject, change)
		}
	}
	for _, k := range a.vague {
		subject, def := "built-in tools", a.def
		if k.kind == "mcp" {
			subject, def = "MCP "+d.q(k.server), a.level(k)
		}
		switch {
		case def == allow: // already the widest it can be
		case d.create && def != off: // new, so it's reported as wider anyway
			d.add(review, subject, "per-tool settings are "+untilApply+"; assumed to follow the defaults")
		default:
			d.add(unsure, subject, "per-tool settings are "+untilApply)
		}
	}
	for _, name := range keys(a.custom) {
		cb, had := b.custom[name]
		if !had {
			continue
		}
		subject := "custom tool " + d.q(name)
		if !reflect.DeepEqual(get(cb, "input_schema"), get(a.custom[name], "input_schema")) {
			d.add(unsure, subject, "accepts different input; compare the schemas")
		}
		if !same(get(cb, "description"), get(a.custom[name], "description")) {
			d.add(review, subject, "description changed")
		}
	}
	for _, name := range []string{"web_fetch", "web_search"} {
		k := tool{"builtin", "", name}
		if b.level(k) != off && a.level(k) != off {
			d.webLimits(name, b.web[name], a.web[name])
		}
	}
}

// covered handles subdomains, and the paths that web_search entries can have.
func covered(host string, by map[string]bool) bool {
	site, _, _ := strings.Cut(host, "/")
	for p := range by {
		if host == p || strings.HasPrefix(host, p+"/") || site == p ||
			(!strings.Contains(p, "/") && strings.HasSuffix(site, "."+p)) {
			return true
		}
	}
	return false
}

func (d *differ) webLimits(name string, before, after any) {
	subject := d.q(name)
	b0, ok1 := stringSet(get(before, "allowed_domains"))
	a0, ok2 := stringSet(get(after, "allowed_domains"))
	b1, ok3 := stringSet(get(before, "blocked_domains"))
	a1, ok4 := stringSet(get(after, "blocked_domains"))
	if !(ok1 && ok2 && ok3 && ok4) {
		d.add(unsure, subject, "domain limits are "+untilApply)
	} else {
		switch {
		case len(b0) > 0 && len(a0) == 0:
			var old []string
			for _, h := range keys(b0) {
				old = append(old, d.q(h))
			}
			d.add(wider, subject, "no longer limited to "+strings.Join(old, ", "))
		case len(b0) == 0 && len(a0) > 0:
			d.add(narrower, subject, "now limited to a list of domains")
		default:
			for _, h := range keys(a0) {
				if !covered(h, b0) {
					d.add(wider, subject, "can now use "+d.q(h))
				}
			}
			for _, h := range keys(b0) {
				if !covered(h, a0) {
					d.add(narrower, subject, "can no longer use all of "+d.q(h))
				}
			}
		}
		for _, h := range keys(b1) {
			if covered(h, a1) {
				continue
			}
			h, path := d.q(h), h
			reachable := len(a0) == 0 || covered(path, a0)
			for allowed := range a0 {
				reachable = reachable || covered(allowed, map[string]bool{path: true})
			}
			if reachable {
				d.add(wider, subject, "no longer fully blocks "+h)
			}
		}
		for _, h := range keys(a1) {
			if !covered(h, b1) {
				d.add(narrower, subject, "now blocks "+d.q(h))
			}
		}
	}

	for _, src := range []string{"client_tool_results", "server_tool_results", "user_input"} {
		b, a := get(before, "url_sources", src), get(after, "url_sources", src)
		cb, ca := choice(b), choice(a)
		if cb == "" {
			cb = "all"
		}
		if ca == "" {
			ca = "all"
		}
		what := "URLs from " + codeSpan(src) + ": " + cb + " → " + ca
		switch {
		case ca == "?" || cb == "?":
			d.add(unsure, subject, "URLs from "+codeSpan(src)+" are "+untilApply)
		case ca == cb && (ca == "all" || ca == "none" || reflect.DeepEqual(a, b)):
		case ca == "all" || cb == "none":
			d.add(wider, subject, what)
		case ca == "none" || cb == "all":
			d.add(narrower, subject, what)
		default:
			d.add(unsure, subject, what+", with a different tool list")
		}
	}
}

func (d *differ) mcpServers(before, after any) {
	parse := func(v any) (map[string]any, bool) {
		out := map[string]any{}
		items, ok := list(v)
		for _, s := range items {
			name, isStr := get(s, "url", "name").(string)
			if _, dup := out[name]; !isStr || dup {
				return nil, false
			}
			out[name] = get(s, "url", "url")
		}
		return out, ok
	}
	b, okB := parse(before)
	a, okA := parse(after)
	if !okB || !okA {
		d.add(unsure, "MCP servers", untilApply+" or not recognised")
		return
	}
	for _, name := range keys(b, a) {
		subject := "MCP server " + d.q(name)
		ub, had := b[name]
		ua, has := a[name]
		hb, ha := host(ub), host(ua)
		switch {
		case !has:
			d.add(narrower, subject, "removed")
		case isUnknown(ua):
			d.add(unsure, subject, "address is "+untilApply)
		case !had:
			d.add(wider, subject, "new connection to "+ha)
		case hb != ha:
			d.add(wider, subject, "now connects to "+ha+" instead of "+hb)
		case same(ub, ua):
		case withoutPassword(ub) == withoutPassword(ua):
			d.add(review, subject, "password changed, still on "+ha)
		default:
			d.add(unsure, subject, "different path, query or username on "+ha+", which can expose different tools")
		}
	}
}

func withoutPassword(v any) string {
	s, _ := v.(string)
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	if u.User != nil {
		u.User = url.User(u.User.Username())
	}
	return u.String()
}

// host is all we print of an MCP URL: the rest can carry a token.
func host(v any) string {
	s, _ := v.(string)
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "(unreadable address)"
	}
	return codeSpan(u.Scheme + "://" + strings.ToLower(u.Host))
}

func (d *differ) skills(before, after any) {
	parse := func(v any) (map[string]any, bool) {
		out := map[string]any{}
		items, ok := list(v)
		for _, s := range items {
			kind := choice(s)
			id, isStr := get(s, kind, "skill_id").(string)
			if !isStr {
				return nil, false
			}
			out[id] = get(s, kind, "version")
		}
		return out, ok
	}
	d.versioned("skill", before, after, parse)
}

// versioned compares things an agent can use that are pinned to a version.
func (d *differ) versioned(noun string, before, after any, parse func(any) (map[string]any, bool)) {
	b, okB := parse(before)
	a, okA := parse(after)
	if !okB || !okA {
		d.add(unsure, noun+"s", "some are "+untilApply+" or not recognised")
		return
	}
	for _, id := range keys(b, a) {
		vb, had := b[id]
		va, has := a[id]
		switch {
		case !had:
			d.add(wider, noun+" "+d.q(id), "added, version "+d.version(va))
		case !has:
			d.add(narrower, noun+" "+d.q(id), "removed")
		case !same(vb, va):
			d.versionChange(noun+" "+d.q(id), id, vb, va)
		}
	}
}

// versionChange is routine when it only follows an edit in the same plan, which
// has its own section in the report.
func (d *differ) versionChange(subject string, id, before, after any) {
	s, _ := id.(string)
	if addr := d.changed[s]; addr != "" && isUnknown(after) {
		d.add(review, subject, "follows the change to "+codeSpan(addr)+" in this plan")
		return
	}
	d.add(unsure, subject, "version "+d.version(before)+" → "+d.version(after)+"; check what the new version can do")
}

func (d *differ) version(v any) string {
	if v == nil {
		return "latest"
	}
	if isUnknown(v) {
		return untilApply
	}
	return d.q(v)
}

func agentRefs(v any) (map[string]any, bool) {
	out := map[string]any{}
	items, ok := list(v)
	for _, x := range items {
		switch choice(x) {
		case "self":
			out["self"] = nil
		case "advisor": // reported as its own switch
		case "agent":
			id, isStr := get(x, "agent", "id").(string)
			if !isStr {
				return nil, false
			}
			out[id] = get(x, "agent", "version")
		default:
			return nil, false
		}
	}
	return out, ok
}

func (d *differ) multiagent(before, after any) {
	const v2 = "multiagent_20261001"
	type caps struct {
		on                   map[string]string // "enabled", "disabled" or "?"
		subagents, workflows any
		advisor              any
	}
	parse := func(v any) (caps, bool) {
		c := caps{on: map[string]string{}}
		// Left out, these plan as unknown. Assuming "enabled" is safe because
		// it's the widest; "disabled" is only assumed for a new agent.
		setting := func(v any, def string) string {
			if v == nil || (isUnknown(v) && (def == "enabled" || d.create)) {
				return def
			}
			return choice(v)
		}
		switch choice(v) {
		case "":
			return c, !isUnknown(v)
		case "coordinator":
			c.on["starting subagents"] = "enabled"
			c.subagents = get(v, "coordinator", "agents")
			items, _ := list(c.subagents)
			for _, x := range items {
				if choice(x) == "advisor" {
					c.on["consulting an advisor model"] = "enabled"
					c.advisor = get(x, "advisor", "model")
				}
			}
			return c, true
		case v2:
			body := get(v, v2)
			sub := setting(get(body, "subagents"), "enabled")
			wf := setting(get(body, "workflows"), "enabled")
			c.on["starting subagents"] = sub
			c.on["starting workflows"] = wf
			c.on["consulting an advisor model"] = setting(get(body, "advisor"), "disabled")
			c.advisor = get(body, "advisor", "enabled", "model")
			if sub != "disabled" {
				c.on["defining its own subagents"] = setting(get(body, "subagents", "enabled", "inline_agents"), "enabled")
				c.subagents = get(body, "subagents", "enabled", "predefined_agents")
			}
			if wf != "disabled" {
				c.on["defining its own workflow agents"] = setting(get(body, "workflows", "enabled", "inline_agents"), "enabled")
				c.workflows = get(body, "workflows", "enabled", "predefined_agents")
			}
			return c, true
		}
		return c, false
	}
	b, okB := parse(before)
	a, okA := parse(after)
	if !okB || !okA {
		d.add(unsure, "multiagent settings", untilApply+" or not recognised")
		return
	}
	for _, k := range keys(b.on, a.on) {
		vb, va := b.on[k], a.on[k]
		switch {
		case vb == "?" || va == "?":
			d.add(unsure, k, untilApply)
		case vb != "enabled" && va == "enabled":
			d.add(wider, k, "now allowed")
		case vb == "enabled" && va != "enabled":
			d.add(narrower, k, "no longer allowed")
		}
	}
	if b.advisor != nil && a.advisor != nil && !same(b.advisor, a.advisor) {
		d.add(review, "advisor model", d.q(b.advisor)+" → "+d.q(a.advisor))
	}
	d.versioned("subagent", b.subagents, a.subagents, agentRefs)
	d.versioned("workflow agent", b.workflows, a.workflows, agentRefs)
}

func (d *differ) identity(before, after any) {
	if d.create && isUnknown(after) {
		return // left out: the default service account
	}
	kb, ka := choice(before), choice(after)
	rb, ra := get(before, "aws_role", "role_arn"), get(after, "aws_role", "role_arn")
	known := func(k string) bool { return k == "" || k == "service_account" || k == "aws_role" }
	switch {
	case !known(kb) || !known(ka) || isUnknown(ra):
		d.add(unsure, "identity", untilApply+" or not recognised")
	case kb != "aws_role" && ka == "aws_role":
		d.add(wider, "identity", "now runs as AWS role "+d.q(ra))
	case kb == "aws_role" && ka != "aws_role":
		d.add(unsure, "identity", "AWS role "+d.q(rb)+" → the default service account; compare what each can do")
	case !same(rb, ra):
		d.add(unsure, "identity", "AWS role "+d.q(rb)+" → "+d.q(ra)+"; compare what each can do")
	}
}

// ---- environments ----

// hostAllowed handles entries like *.example.com in an environment's hosts.
func hostAllowed(h string, by map[string]bool) bool {
	if by[h] {
		return true
	}
	for p := range by {
		if strings.HasPrefix(p, "*.") && strings.HasSuffix(h, p[1:]) {
			return true
		}
	}
	return false
}

func (d *differ) packages(before, after any) {
	for _, m := range []string{"apt", "cargo", "gem", "go", "npm", "pip"} {
		b, _ := stringSet(get(before, "config", "cloud", "packages", m))
		raw := get(after, "config", "cloud", "packages", m)
		a, ok := stringSet(raw)
		if !ok && !(d.create && isUnknown(raw)) {
			d.add(unsure, m+" packages", "some are "+untilApply)
			continue
		}
		for _, p := range keys(a) {
			if !b[p] {
				d.add(review, m+" package "+d.q(p), "will be installed")
			}
		}
	}
}

func (d *differ) environment(before, after any) {
	d.newFields("environment", before, after)
	if b, a := get(before, "scope"), get(after, "scope"); !d.create && !same(b, a) {
		if a == "account" {
			d.add(narrower, "scope", d.q(b)+" → "+d.q(a))
		} else {
			d.add(wider, "scope", d.q(b)+" → "+d.q(a)+", so more people can use it")
		}
	}
	d.packages(before, after)
	kind := func(v any) string {
		switch k := choice(get(v, "config")); k {
		case "cloud":
			return choice(get(v, "config", "cloud", "networking"))
		default:
			return k
		}
	}
	const subject = "network"
	kb, ka := kind(before), kind(after)
	switch {
	case ka == "self_hosted":
		if kb != ka {
			d.add(unsure, subject, "self-hosted, so its limits are set outside Terraform")
		}
	case ka == "unrestricted":
		if kb == "self_hosted" || (kb == "" && !d.create) || kb == "?" {
			d.add(unsure, subject, "now `unrestricted`; the earlier limits aren't in the plan")
		} else if kb != ka {
			d.add(wider, subject, "now `unrestricted`, so it can reach any host")
		}
	case ka != "limited":
		if ka == "" && kb == "" && !d.create {
			return
		}
		d.add(unsure, subject, "not set or "+untilApply+"; it may be unrestricted")
	case kb == "unrestricted":
		d.add(narrower, subject, "`unrestricted` → `limited`")
	case kb != "limited" && !d.create:
		d.add(unsure, subject, "now `limited`; the earlier limits aren't in the plan")
	default:
		b, a := get(before, "config", "cloud", "networking", "limited"), get(after, "config", "cloud", "networking", "limited")
		hb, okB := stringSet(get(b, "allowed_hosts"))
		ha, okA := stringSet(get(a, "allowed_hosts"))
		if !okA || !okB {
			d.add(unsure, subject, "allowed hosts are "+untilApply)
		} else {
			for _, h := range keys(hb, ha) {
				if ha[h] && !hostAllowed(h, hb) {
					d.add(wider, subject, "can now reach "+d.q(h))
				} else if hb[h] && !hostAllowed(h, ha) {
					d.add(narrower, subject, "can no longer reach "+d.q(h))
				}
			}
		}
		for _, f := range [][2]string{
			{"allow_package_managers", "public package registries"},
			{"allow_mcp_servers", "the agent's MCP servers"},
		} {
			vb, va := get(b, f[0]), get(a, f[0])
			switch {
			case isUnknown(va) && d.create:
				d.add(review, subject, "access to "+f[1]+" isn't set; the default is off")
			case isUnknown(va):
				d.add(unsure, subject, "access to "+f[1]+" is "+untilApply)
			case va == true && vb != true:
				d.add(wider, subject, "can now reach "+f[1])
			case va != true && vb == true:
				d.add(narrower, subject, "can no longer reach "+f[1])
			}
		}
	}
}

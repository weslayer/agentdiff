// Command agentdiff reads `terraform show -json` output and reports what
// Claude Managed Agents could newly do if the plan were applied.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf16"
)

type plan struct {
	FormatVersion   string          `json:"format_version"`
	Errored         bool            `json:"errored"`
	PlannedValues   json.RawMessage `json:"planned_values"`
	Deferred        []any           `json:"deferred_changes"`
	ResourceChanges []struct {
		Address  string `json:"address"`
		Provider string `json:"provider_name"`
		Mode     string `json:"mode"`
		Type     string `json:"type"`
		Change   struct {
			Actions         []string `json:"actions"`
			Before          any      `json:"before"`
			After           any      `json:"after"`
			AfterUnknown    any      `json:"after_unknown"`
			BeforeSensitive any      `json:"before_sensitive"`
			AfterSensitive  any      `json:"after_sensitive"`
		} `json:"change"`
	} `json:"resource_changes"`
}

type severity int

const (
	wider severity = iota
	unsure
	review
	narrower
)

var headings = [...]string{
	wider:    "⚠ Wider access",
	unsure:   "❓ Can't tell, check by hand",
	review:   "Worth reviewing",
	narrower: "Narrower access",
}

type finding struct {
	sev             severity
	subject, change string
}

type report struct {
	address  string
	findings []finding
	print    string // see fingerprint
}

// Resources that don't decide what an agent can do. Anything else from the
// official provider that isn't handled below is flagged.
var ignored = map[string]bool{}

func init() {
	for _, t := range strings.Fields(`beta_claude_tag_bundle_target beta_claude_tag_slack_channel
		beta_claude_tag_slack_workspace beta_external_storage beta_organization_webhook beta_rbac_group
		beta_rbac_group_member beta_spend_limit beta_telemetry_destination beta_workspace compliance_settings
		external_key federation_issuer federation_rule federation_rule_workspace rbac_group rbac_group_member
		service_account telemetry_destination workspace workspace_member workspace_service_account`) {
		ignored["anthropic_"+t] = true
	}
}

func analyze(r io.Reader) (_ []report, err error) {
	defer func() { // a crash would exit 2, which means "wider access"
		if p := recover(); p != nil {
			err = fmt.Errorf("could not understand this plan, please report it: %v", p)
		}
	}()
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(raw, []byte("\xff\xfe")) { // PowerShell 5.1 writes UTF-16 with >
		units := make([]uint16, len(raw)/2-1)
		for i := range units {
			units[i] = uint16(raw[2*i+2]) | uint16(raw[2*i+3])<<8
		}
		raw = []byte(string(utf16.Decode(units)))
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")) // PowerShell adds a BOM
	var p plan
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("not valid plan JSON (use `terraform show -json plan.out`): %w", err)
	}
	if !strings.HasPrefix(p.FormatVersion, "1.") {
		return nil, fmt.Errorf("unsupported plan format_version %q", p.FormatVersion)
	}
	if p.PlannedValues == nil && p.ResourceChanges == nil {
		return nil, errors.New("this JSON is not a plan; pass a saved plan file to `terraform show -json`")
	}
	if p.Errored {
		return nil, errors.New("the plan errored, so it is incomplete")
	}

	if len(p.Deferred) > 0 {
		return nil, errors.New("the plan defers some changes, so it is incomplete")
	}

	changed := map[string]string{}
	for _, rc := range p.ResourceChanges {
		switch rc.Type {
		case "anthropic_beta_agent", "anthropic_beta_skill", "anthropic_skill":
			if id, ok := get(rc.Change.Before, "id").(string); ok && strings.Join(rc.Change.Actions, ",") == "update" {
				changed[id] = rc.Address
			}
		}
	}

	var reports []report
	for _, rc := range p.ResourceChanges {
		if rc.Mode != "managed" {
			continue
		}
		acts := strings.Join(rc.Change.Actions, ",")
		if acts == "no-op" || acts == "read" {
			continue
		}
		d := &differ{redact: map[string]bool{}, changed: changed, create: rc.Change.Before == nil}
		d.markSensitive(rc.Change.Before, rc.Change.BeforeSensitive)
		d.markSensitive(rc.Change.After, rc.Change.AfterSensitive)
		before := rc.Change.Before
		after := overlayUnknown(rc.Change.After, rc.Change.AfterUnknown)

		var compare func(b, a any)
		switch rc.Type {
		case "anthropic_beta_agent":
			compare = d.agent
		case "anthropic_beta_environment":
			compare = d.environment
		case "anthropic_beta_deployment":
			compare = d.deployment
		case "anthropic_beta_bedrock_agent", "anthropic_beta_vault_credential", "anthropic_beta_tunnel":
			// These decide what an agent can reach, but aren't compared yet.
			compare = d.fields(unsure)
		case "anthropic_skill", "anthropic_beta_skill", "anthropic_beta_memory_store", "anthropic_beta_memory",
			"anthropic_beta_vault", "anthropic_beta_bedrock_memory_store", "anthropic_beta_bedrock_memory",
			"anthropic_beta_tunnel_certificate":
			compare = d.fields(review)
		default:
			if ignored[rc.Type] || !strings.HasSuffix(rc.Provider, "/anthropics/anthropic") {
				continue
			}
			compare = func(_, _ any) {
				d.add(unsure, "resource", "changed, but this version of agentdiff doesn't know this type")
			}
		}
		switch acts {
		case "delete":
			d.add(narrower, "resource", "removed")
		case "forget":
			d.add(review, "resource", "no longer managed by Terraform, but it still exists")
		default:
			compare(before, after)
		}
		// Kept even without findings, so the fingerprint covers every change.
		reports = append(reports, report{rc.Address, d.findings, fingerprint(before, after)})
	}
	return reports, nil
}

func render(w io.Writer, reports []report) {
	fmt.Fprintln(w, "## Agent access changes")
	found := false
	for _, r := range reports {
		found = found || len(r.findings) > 0
	}
	if !found {
		fmt.Fprintln(w, "\nNo agent or environment access changes found.")
		return
	}
	all := sha256.New()
	for _, r := range reports {
		fmt.Fprintf(all, "%q %s\n", r.address, r.print)
		if len(r.findings) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n### %s\n", codeSpan(r.address))
		for sev := wider; sev <= narrower; sev++ {
			// Group subjects that share a change, so a new toolset is one line.
			bySubject := map[string][]string{}
			var order []string
			for _, f := range r.findings {
				if f.sev != sev {
					continue
				}
				if bySubject[f.change] == nil {
					order = append(order, f.change)
				}
				bySubject[f.change] = append(bySubject[f.change], f.subject)
			}
			if len(order) == 0 {
				continue
			}
			fmt.Fprintf(w, "\n**%s**\n", headings[sev])
			for _, change := range order {
				s := bySubject[change]
				sort.Strings(s)
				fmt.Fprintf(w, "- %s: %s\n", strings.Join(s, ", "), change)
			}
		}
	}
	// Invisible in Markdown. It makes the report differ whenever the changes do.
	fmt.Fprintf(w, "\n<!-- fingerprint %s -->\n", slowHash(all.Sum(nil)))
}

func needsAttention(reports []report) bool {
	for _, r := range reports {
		for _, f := range r.findings {
			if f.sev == wider || f.sev == unsure {
				return true
			}
		}
	}
	return false
}

func main() {
	fail := flag.Bool("fail", false, "exit 2 if access gets wider or can't be determined")
	prNumber := flag.Bool("pr-number", false, "print the pull request number from a GitHub event (used by action.sh)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: agentdiff [-fail] [plan.json]   (reads stdin without a file)")
		flag.PrintDefaults()
	}
	flag.Parse()

	var in io.Reader = os.Stdin
	if flag.NArg() > 1 {
		flag.Usage()
		os.Exit(1)
	}
	if flag.NArg() == 1 {
		f, err := os.Open(flag.Arg(0))
		if err != nil {
			fmt.Fprintln(os.Stderr, "agentdiff:", err)
			os.Exit(1)
		}
		defer f.Close()
		in = f
	}
	if *prNumber {
		var event struct {
			PullRequest struct {
				Number int `json:"number"`
			} `json:"pull_request"`
		}
		if err := json.NewDecoder(in).Decode(&event); err != nil {
			fmt.Fprintln(os.Stderr, "agentdiff:", err)
			os.Exit(1)
		}
		if event.PullRequest.Number > 0 {
			fmt.Println(event.PullRequest.Number)
		}
		return
	}
	reports, err := analyze(in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentdiff:", err)
		os.Exit(1)
	}
	render(os.Stdout, reports)
	if *fail && needsAttention(reports) {
		os.Exit(2)
	}
}

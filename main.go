// Command agentdiff reads `terraform show -json` output and reports what
// Claude Managed Agents could newly do if the plan were applied.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

type plan struct {
	FormatVersion   string          `json:"format_version"`
	Errored         bool            `json:"errored"`
	PlannedValues   json.RawMessage `json:"planned_values"`
	ResourceChanges []struct {
		Address string `json:"address"`
		Mode    string `json:"mode"`
		Type    string `json:"type"`
		Change  struct {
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
}

func analyze(r io.Reader) ([]report, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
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

	var reports []report
	for _, rc := range p.ResourceChanges {
		if rc.Mode != "managed" {
			continue
		}
		acts := strings.Join(rc.Change.Actions, ",")
		if acts == "no-op" || acts == "read" {
			continue
		}
		d := &differ{redact: map[string]bool{}, create: rc.Change.Before == nil}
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
		case "anthropic_beta_bedrock_agent":
			compare = func(_, _ any) { d.add(unsure, "Bedrock agent", "not supported by agentdiff yet") }
		default:
			continue
		}
		switch acts {
		case "delete":
			d.add(narrower, "resource", "removed")
		case "forget":
			d.add(review, "resource", "no longer managed by Terraform, but it still exists")
		default:
			compare(before, after)
		}
		if len(d.findings) > 0 {
			reports = append(reports, report{rc.Address, d.findings})
		}
	}
	return reports, nil
}

func render(w io.Writer, reports []report) {
	fmt.Fprintln(w, "## Agent access changes")
	if len(reports) == 0 {
		fmt.Fprintln(w, "\nNo agent or environment access changes found.")
		return
	}
	for _, r := range reports {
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

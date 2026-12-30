// command custody-eval runs the golden set and reports pass or fail
//
// this exists as its own binary rather than as a go test so the same harness
// can be pointed at a scenario directory outside the repo, which is what
// happens when someone wants to check custody against their own workspace
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/angadv12/custody/internal/evalrun"
)

func main() {
	dir := flag.String("scenarios", "evals/scenarios", "directory of scenario json files")
	asJSON := flag.Bool("json", false, "emit results as json")
	flag.Parse()

	ok, err := run(*dir, *asJSON, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "custody-eval:", err)
	}
	if err != nil || !ok {
		os.Exit(1)
	}
}

// run grades every scenario in dir and reports whether all of them passed. it
// is apart from main so the sandboxes are removed before the process exits
func run(dir string, asJSON bool, out io.Writer) (bool, error) {
	scenarios, err := evalrun.Load(dir)
	if err != nil {
		return false, err
	}
	if len(scenarios) == 0 {
		return false, fmt.Errorf("no scenarios found in %s", dir)
	}

	work, err := os.MkdirTemp("", "custody-eval")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(work)

	results := make([]evalrun.Result, 0, len(scenarios))
	ok := true
	for i, s := range scenarios {
		res, err := evalrun.Run(s, filepath.Join(work, fmt.Sprintf("%02d-%s", i, s.Name)))
		if err != nil {
			return false, err
		}
		results = append(results, res)
		ok = ok && res.Pass
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return ok, enc.Encode(results)
	}
	printResults(out, results)
	return ok, nil
}

func printResults(out io.Writer, results []evalrun.Result) {
	categories := make(map[string]bool)
	nameWidth, categoryWidth := 0, 0
	for _, r := range results {
		nameWidth = max(nameWidth, len(r.Name))
		if r.Category != "" {
			categories[r.Category] = true
			categoryWidth = max(categoryWidth, len(label(r)))
		}
	}

	passed, clean, falsePositives := 0, 0, 0
	for _, r := range results {
		status := "FAIL"
		if r.Pass {
			status = "PASS"
			passed++
		}
		if r.ExpectClean {
			clean++
			falsePositives += len(r.Got)
		}
		fmt.Fprintf(out, "%s  ", status)
		if categoryWidth > 0 {
			fmt.Fprintf(out, "%-*s  ", categoryWidth, label(r))
		}
		fmt.Fprintf(out, "%-*s  rules=%v\n", nameWidth, r.Name, r.Got)
		for _, reason := range r.Reasons {
			fmt.Fprintf(out, "        %s\n", reason)
		}
	}

	fmt.Fprintf(out, "\n%d/%d scenarios passed", passed, len(results))
	if n := len(categories); n > 0 {
		fmt.Fprintf(out, " across %d %s", n, plural(n, "category", "categories"))
	}
	fmt.Fprintf(out, "\n%d false %s on %d clean %s\n", falsePositives,
		plural(falsePositives, "positive", "positives"), clean, plural(clean, "scenario", "scenarios"))
}

// label is the category column, blank for a scenario that has none
func label(r evalrun.Result) string {
	if r.Category == "" {
		return ""
	}
	return "[" + r.Category + "]"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

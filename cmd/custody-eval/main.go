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
	"os"
	"path/filepath"

	"github.com/angadv12/custody/internal/evalrun"
)

func main() {
	dir := flag.String("scenarios", "evals/scenarios", "directory of scenario json files")
	asJSON := flag.Bool("json", false, "emit results as json")
	flag.Parse()

	scenarios, err := evalrun.Load(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "custody-eval:", err)
		os.Exit(1)
	}
	if len(scenarios) == 0 {
		fmt.Fprintf(os.Stderr, "custody-eval: no scenarios found in %s\n", *dir)
		os.Exit(1)
	}

	work, err := os.MkdirTemp("", "custody-eval")
	if err != nil {
		fmt.Fprintln(os.Stderr, "custody-eval:", err)
		os.Exit(1)
	}
	defer os.RemoveAll(work)

	results := make([]evalrun.Result, 0, len(scenarios))
	failed := 0
	for i, s := range scenarios {
		sandbox := filepath.Join(work, fmt.Sprintf("%02d-%s", i, s.Name))
		res, err := evalrun.Run(s, sandbox)
		if err != nil {
			fmt.Fprintln(os.Stderr, "custody-eval:", err)
			os.Exit(1)
		}
		results = append(results, res)
		if !res.Pass {
			failed++
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			fmt.Fprintln(os.Stderr, "custody-eval:", err)
			os.Exit(1)
		}
	} else {
		for _, r := range results {
			status := "PASS"
			if !r.Pass {
				status = "FAIL"
			}
			fmt.Printf("%s  %-28s  rules=%v\n", status, r.Name, r.Got)
			for _, reason := range r.Reasons {
				fmt.Printf("        %s\n", reason)
			}
		}
		fmt.Printf("\n%d/%d scenarios passed\n", len(results)-failed, len(results))
	}

	if failed > 0 {
		os.Exit(1)
	}
}

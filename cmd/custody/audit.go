package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/angadv12/custody/internal/audit"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/verify"
	"github.com/angadv12/custody/internal/workspace"
)

// evidence is the part of a ledger that can vouch for a file: entries signed
// with the registered key of a trusted agent that was allowed to act
type evidence struct {
	entries  []envelope.Envelope
	trusted  map[string]bool
	findings int // everything verify reported, used here or not
}

func loadEvidence(ws *workspace.Workspace) (evidence, error) {
	rep, err := verify.Run(ws.IDs, ws.Log, ws.CAS)
	if err != nil {
		return evidence{}, err
	}
	grants, err := ws.IDs.All()
	if err != nil {
		return evidence{}, err
	}
	entries, err := ws.Log.All()
	if err != nil {
		return evidence{}, err
	}

	keys := trustedKeys(grants, rep.Findings)
	ev := evidence{trusted: make(map[string]bool, len(keys)), findings: len(rep.Findings)}
	for id := range keys {
		ev.trusted[id] = true
	}

	// a genuine signature is not authority. an agent that was revoked, had
	// expired or lacked the capability vouches for nothing
	type action struct {
		seq   uint64
		agent string
	}
	unauthorized := make(map[action]bool)
	for _, f := range rep.Findings {
		switch f.Rule {
		case verify.RuleAgentRevoked, verify.RuleGrantExpired, verify.RuleCapabilityDenied:
			unauthorized[action{f.Seq, f.Agent}] = true
		}
	}
	for _, e := range audit.BindKeys(entries, keys) {
		// the key is public, so naming the right one proves nothing on its own
		pub, err := identity.DecodeKey(e.SignerKey)
		if err != nil || !e.VerifySignature(pub) {
			continue
		}
		if !unauthorized[action{e.Action.Seq, e.Action.AgentID}] {
			ev.entries = append(ev.entries, e)
		}
	}
	return ev, nil
}

// trustedKeys maps each agent whose whole grant chain verified to its public
// key. the verifier reports a grant finding against every bad link, so an agent
// is trusted when nobody from it up to the root has one
func trustedKeys(grants []identity.SignedGrant, findings []verify.Finding) map[string]string {
	bad := make(map[string]bool)
	for _, f := range findings {
		if strings.HasPrefix(f.Rule, "grant.") {
			bad[f.Agent] = true
		}
	}
	byID := grantsByID(grants)
	keys := make(map[string]string, len(byID))
	for id, sg := range byID {
		// a chain without a cycle is no longer than the registry
		cur := id
		for range len(byID) {
			link, ok := byID[cur]
			if !ok || bad[cur] {
				break
			}
			if cur == identity.RootID {
				keys[id] = sg.Grant.PublicKey
				break
			}
			cur = link.Grant.ParentID
		}
	}
	return keys
}

// grantsByID indexes a registry. the first grant for an id wins, as it does for
// the verifier
func grantsByID(grants []identity.SignedGrant) map[string]identity.SignedGrant {
	byID := make(map[string]identity.SignedGrant, len(grants))
	for _, sg := range grants {
		if _, dup := byID[sg.Grant.AgentID]; !dup {
			byID[sg.Grant.AgentID] = sg
		}
	}
	return byID
}

// cmdAudit starts from the disk and asks who wrote each file
func cmdAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	dir := dirFlag(fs)
	ignore := fs.String("ignore", "", "comma separated globs to leave out, added to .custodyignore")
	asJSON := fs.Bool("json", false, "emit the report as json")
	wsDir, err := parsePositional(fs, args)
	if err != nil {
		return err
	}
	if wsDir == "" {
		wsDir = "."
	}

	ev, err := loadEvidence(workspace.Open(*dir))
	if err != nil {
		return err
	}
	rep, err := audit.Run(wsDir, ev.entries, ev.trusted, splitList(*ignore))
	if err != nil {
		return err
	}
	if ev.findings > 0 {
		fmt.Fprintf(os.Stderr, "custody: the ledger itself has %d findings, run custody verify\n", ev.findings)
	}

	if *asJSON {
		if err := printJSON(rep); err != nil {
			return err
		}
	} else {
		fmt.Printf("%d files, %d attested, %d modified, %d orphans\n",
			rep.TotalFiles, rep.Attested, rep.Modified, rep.Orphans)
		for _, f := range rep.Files {
			fmt.Printf("  %-8s  %s", f.Status, f.Path)
			if f.Agent != "" {
				fmt.Printf("  agent %s  seq %d", f.Agent, f.Seq)
			}
			fmt.Println()
		}
		if rep.OK() {
			fmt.Println("OK: every file has a signed write behind it")
		}
	}
	if !rep.OK() {
		return errFindings
	}
	return nil
}

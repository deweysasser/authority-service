package program

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"

	"github.com/deweysasser/authority-service/internal/client"
	"github.com/deweysasser/authority-service/internal/store"
)

// DelegateCmd delegates a seat on one request (by id) or on a standing
// request (--standing).
type DelegateCmd struct {
	APIFlags
	ID       string `arg:"" optional:"" help:"Request id"`
	Standing string `help:"Delegate my seat on every case of this standing request"`
	To       string `required:"" help:"Actor to delegate to"`
	Note     string `help:"Note for the delegate"`
}

// Run implements delegate.
func (c *DelegateCmd) Run(ctx context.Context) error {
	cl := c.client()
	switch {
	case c.Standing != "" && c.ID == "":
		var d store.Delegation
		if err := cl.Do(ctx, "POST", "/delegations",
			map[string]string{"standing": c.Standing, "to": c.To, "note": c.Note}, &d); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "delegation %s: %s → %s on standing %s\n", d.ID, d.Delegator.Name, d.Delegate.Name, c.Standing)
		return nil
	case c.ID != "" && c.Standing == "":
		var doc client.Doc
		if err := cl.Do(ctx, "POST", "/request/"+url.PathEscape(c.ID)+"/delegate",
			map[string]string{"to": c.To, "note": c.Note}, &doc); err != nil {
			return err
		}
		return printDoc(doc, false)
	}
	return errors.New("give a request id or --standing, not both")
}

// EscalateCmd hands a seat back to the human above.
type EscalateCmd struct {
	APIFlags
	ID   string `arg:"" help:"Request id"`
	Note string `help:"Why (shown to the human)"`
}

// Run implements escalate.
func (c *EscalateCmd) Run(ctx context.Context) error {
	var doc client.Doc
	if err := c.client().Do(ctx, "POST", "/request/"+url.PathEscape(c.ID)+"/escalate",
		map[string]string{"note": c.Note}, &doc); err != nil {
		return err
	}
	return printDoc(doc, false)
}

// DelegationsCmd lists my delegations, or revokes one.
type DelegationsCmd struct {
	APIFlags
	Revoke string `help:"Revoke this delegation id"`
}

// Run implements delegations.
func (c *DelegationsCmd) Run(ctx context.Context) error {
	cl := c.client()
	if c.Revoke != "" {
		return cl.Do(ctx, "POST", "/delegations/"+url.PathEscape(c.Revoke)+"/revoke", nil, nil)
	}
	var out struct {
		Delegations []store.Delegation `json:"delegations"`
	}
	if err := cl.Do(ctx, "GET", "/delegations", nil, &out); err != nil {
		return err
	}
	for _, d := range out.Delegations {
		_, _ = fmt.Fprintf(stdout, "%s  %s → %s  %s %s\n", d.ID, d.Delegator.Name, d.Delegate.Name, d.ScopeKind, d.ScopeName)
	}
	return nil
}

// StandingCmd manages standing requests.
type StandingCmd struct {
	List    StandingListCmd    `cmd:"" default:"withargs" help:"List standing requests I can see"`
	Create  StandingCreateCmd  `cmd:"" help:"Create from a JSON file (StandingInput)"`
	Update  StandingUpdateCmd  `cmd:"" help:"Replace a standing request's policy from a JSON file"`
	Archive StandingArchiveCmd `cmd:"" help:"Stop new cases"`
}

// StandingListCmd lists standing requests.
type StandingListCmd struct {
	APIFlags
	JSON bool `name:"json"`
}

// Run implements standing list.
func (c *StandingListCmd) Run(ctx context.Context) error {
	var out struct {
		Standing []store.StandingRequest `json:"standing"`
	}
	if err := c.client().Do(ctx, "GET", "/standing", nil, &out); err != nil {
		return err
	}
	if c.JSON {
		return json.NewEncoder(stdout).Encode(out.Standing)
	}
	for _, st := range out.Standing {
		_, _ = fmt.Fprintf(stdout, "%-20s %d of %d  %s  (client %s, owner %s)\n", st.Key, st.Quorum, len(st.Panel),
			st.Title, st.Client.Name, st.Owner.Name)
	}
	return nil
}

// StandingCreateCmd creates a standing request.
type StandingCreateCmd struct {
	APIFlags
	File string `arg:"" type:"path" help:"JSON file: {client, key, panel, quorum, title, scope, duration, ...}"`
}

// Run implements standing create.
func (c *StandingCreateCmd) Run(ctx context.Context) error {
	b, err := os.ReadFile(c.File) // #nosec G304 -- a path the CLI user named
	if err != nil {
		return err
	}
	var st store.StandingRequest
	if err := c.client().Do(ctx, "POST", "/standing", json.RawMessage(b), &st); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "created standing request %s (%s)\n", st.Key, st.ID)
	return nil
}

// StandingUpdateCmd replaces a standing request's policy.
type StandingUpdateCmd struct {
	APIFlags
	Key  string `arg:""`
	File string `arg:"" type:"path"`
}

// Run implements standing update.
func (c *StandingUpdateCmd) Run(ctx context.Context) error {
	b, err := os.ReadFile(c.File) // #nosec G304 -- a path the CLI user named
	if err != nil {
		return err
	}
	return c.client().Do(ctx, "PUT", "/standing/"+url.PathEscape(c.Key), json.RawMessage(b), nil)
}

// StandingArchiveCmd archives a standing request.
type StandingArchiveCmd struct {
	APIFlags
	Key string `arg:""`
}

// Run implements standing archive.
func (c *StandingArchiveCmd) Run(ctx context.Context) error {
	return c.client().Do(ctx, "POST", "/standing/"+url.PathEscape(c.Key)+"/archive", nil, nil)
}

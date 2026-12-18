package program

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/client"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/server"
	"github.com/deweysasser/authority-service/internal/store"
)

// Output streams, replaceable in tests.
var (
	stdout io.Writer = os.Stdout
	stderr io.Writer = os.Stderr
)

// Exit codes for ask --wait and watch (spec §11).
const (
	ExitApproved  = 0
	ExitRejected  = 10
	ExitExpired   = 11
	ExitWithdrawn = 12
	ExitLapsed    = 13
)

// APIFlags are the connection flags of every client command.
type APIFlags struct {
	ServerURL string `name:"server" env:"APPROVAL_SERVER" default:"http://127.0.0.1:8080" help:"Server base URL"`
	Token     string `env:"APPROVAL_TOKEN" help:"API token (apc_ for askers, aph_/apa_ for voters); default: the one saved by 'approval login'"`
}

func (f APIFlags) client() *client.Client {
	tok := f.Token
	if tok == "" {
		tok = savedToken(f.ServerURL)
	}
	return client.New(f.ServerURL, tok)
}

func readFileOrEmpty(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path) // #nosec G304 -- a path the CLI user named
}

// AskCmd creates a request and optionally waits for its result.
type AskCmd struct {
	APIFlags

	To                []string `sep:"," help:"Human(s) to ask, comma-separated"`
	Standing          string   `help:"File a case of this standing request instead (scope file holds requested values)"`
	Quorum            int      `help:"Approvals needed (required with more than one human)"`
	NoVeto            bool     `help:"A reject does not veto; only count approvals"`
	MinHuman          int      `help:"Approvals that must come from humans"`
	Title             string   `help:"Title (one-off requests)"`
	Justification     string   `help:"Why the request is made"`
	JustificationFile string   `type:"path" help:"Read the justification from a file (- for stdin)"`
	Question          string   `help:"The question to answer"`
	ScopeFile         string   `type:"path" help:"Scope schema JSON file ({\"fields\": [...]})"`
	Duration          string   `help:"For up to this long, from when enough people approve, e.g. 4h"`
	Until             string   `help:"Not past this time, whenever people approve: 18:00, \"2026-12-18 18:00\" (local time) or RFC 3339"`
	DurationRequired  bool     `help:"Approvals must be time-limited"`
	Priority          string   `enum:"low,normal,high" default:"normal" help:"Priority"`
	Expires           string   `help:"Stop waiting for a result after this long, e.g. 2h (default 24h with a quorum over 1)"`
	IdempotencyKey    string   `help:"Repeat-safe key: the same key returns the original request"`
	Wait              bool     `help:"Wait for the result and exit with its code"`
	JSON              bool     `name:"json" help:"Print the full request document"`
}

// Run implements ask.
func (c *AskCmd) Run(ctx context.Context) error {
	if (len(c.To) == 0) == (c.Standing == "") {
		return errors.New("give either --to or --standing")
	}
	nr := store.NewRequest{To: c.To, Standing: c.Standing, Quorum: c.Quorum, MinHumanApprovals: c.MinHuman,
		Title: c.Title, Justification: c.Justification, Question: c.Question, Priority: c.Priority}
	if c.NoVeto {
		f := false
		nr.Veto = &f
	}
	b, err := readFileOrEmpty(c.JustificationFile)
	if err != nil {
		return err
	}
	if b != nil {
		nr.Justification = string(b)
	}
	if b, err = readFileOrEmpty(c.ScopeFile); err != nil {
		return err
	} else if b != nil {
		if !json.Valid(b) {
			return errors.New("scope file is not valid JSON")
		}
		nr.Scope = b
	}
	if c.Duration != "" || c.Until != "" {
		nr.Duration = &scope.DurationPolicy{Required: c.DurationRequired}
		if c.Duration != "" {
			d, err := time.ParseDuration(c.Duration)
			if err != nil {
				return fmt.Errorf("--duration: %w", err)
			}
			nr.Duration.Requested = scope.Duration(d)
		}
		if nr.Duration.Until, err = parseUntil(c.Until, time.Now()); err != nil {
			return err
		}
	}
	if c.Expires != "" {
		d, err := time.ParseDuration(c.Expires)
		if err != nil {
			return fmt.Errorf("--expires: %w", err)
		}
		t := time.Now().Add(d)
		nr.ExpiresAt = &t
	}

	cl := c.client()
	doc, err := cl.CreateRequest(ctx, nr, c.IdempotencyKey)
	if err != nil {
		return err
	}
	// The link and code go to stderr at once, for handing to an approver in band.
	_, _ = fmt.Fprintf(stderr, "request %s\napproval link: %s\ncode: %s\n", doc.ID, doc.URL, doc.Code)
	if !c.Wait {
		return printDoc(doc, c.JSON)
	}
	doc, err = waitResult(ctx, cl, doc.ID, 0)
	if err != nil {
		return err
	}
	if err := printDoc(doc, c.JSON); err != nil {
		return err
	}
	if code := exitCode(doc); code != 0 {
		exitFunc(code)
	}
	return nil
}

// parseUntil reads an --until flag: RFC 3339, a local date and time, or a
// local time of day (its next occurrence). Empty is nil.
func parseUntil(s string, now time.Time) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return &t, nil
	}
	for _, f := range []string{"2006-01-02 15:04", "2006-01-02T15:04"} {
		if t, err := time.ParseInLocation(f, s, now.Location()); err == nil {
			return &t, nil
		}
	}
	if c, err := time.Parse("15:04", s); err == nil {
		t := time.Date(now.Year(), now.Month(), now.Day(), c.Hour(), c.Minute(), 0, 0, now.Location())
		if !t.After(now) {
			t = time.Date(now.Year(), now.Month(), now.Day()+1, c.Hour(), c.Minute(), 0, 0, now.Location())
		}
		return &t, nil
	}
	return nil, fmt.Errorf("--until %q: want 18:00, \"2026-12-18 18:00\" or RFC 3339", s)
}

// limitText says how long an approval lasts.
func limitText(v *store.VoteDoc) string {
	switch {
	case v.Choice != "approve":
		return ""
	case v.Expired:
		return ", ended"
	case v.ValidUntil != nil:
		return " until " + v.ValidUntil.Format(time.RFC3339)
	}
	out := ""
	if v.Duration != nil {
		out = fmt.Sprintf(" for up to %s once enough approve", time.Duration(*v.Duration))
	}
	if v.Until != nil {
		out += ", not past " + v.Until.Format(time.RFC3339)
	}
	return out
}

// waitResult long-polls until the revision exceeds after or the request ends.
func waitResult(ctx context.Context, cl *client.Client, id string, after int) (client.Doc, error) {
	for {
		doc, err := cl.Get(ctx, id, server.MaxWait, after)
		if err != nil {
			return doc, err
		}
		if doc.Revision > after || doc.Terminal() {
			return doc, nil
		}
	}
}

func exitCode(d client.Doc) int {
	switch d.State {
	case store.ReqWithdrawn:
		return ExitWithdrawn
	case store.ReqExpired:
		return ExitExpired
	case store.ReqLapsed:
		return ExitLapsed
	}
	if d.Result != nil {
		switch d.Result.Status {
		case store.ReqRejected:
			return ExitRejected
		case store.ReqLapsed:
			return ExitLapsed
		}
	}
	return ExitApproved
}

func printDoc(d client.Doc, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(d)
	}
	w := stdout
	_, _ = fmt.Fprintf(w, "%s  %s  [%s]  %s\n", d.ID, d.Code, d.State, d.Title)
	if d.Result != nil {
		_, _ = fmt.Fprintf(w, "result rev %d: %s (%s)\n", d.Result.Revision, d.Result.Status, d.Result.Reason)
		printScope(w, d.Result.Scope)
		if d.Result.ValidUntil != nil {
			_, _ = fmt.Fprintf(w, "  valid until %s\n", d.Result.ValidUntil.Format(time.RFC3339))
		}
	}
	for _, st := range d.Seats {
		v := "not voted"
		if st.Vote != nil {
			v = fmt.Sprintf("%s by %s%s", st.Vote.Choice, st.Vote.By.Name, limitText(st.Vote))
			if st.Vote.Note != "" {
				v += fmt.Sprintf(" (%q)", st.Vote.Note)
			}
		}
		_, _ = fmt.Fprintf(w, "  seat %d %s: %s\n", st.Seat, st.Owner.Name, v)
	}
	return nil
}

func printScope(w io.Writer, s scope.Values) {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = fmt.Fprintf(w, "  %s: %s\n", k, s[k])
	}
}

// StatusCmd shows a request.
type StatusCmd struct {
	APIFlags
	ID   string `arg:"" help:"Request id"`
	JSON bool   `name:"json" help:"Print the full document"`
}

// Run implements status.
func (c *StatusCmd) Run(ctx context.Context) error {
	doc, err := c.client().Get(ctx, c.ID, 0, 0)
	if err != nil {
		return err
	}
	return printDoc(doc, c.JSON)
}

// WatchCmd prints each result revision until the request ends.
type WatchCmd struct {
	APIFlags
	ID            string `arg:"" help:"Request id"`
	AfterRevision int    `help:"Start after this revision"`
	JSON          bool   `name:"json" help:"Print full documents (one JSON object per line)"`
}

// Run implements watch.
func (c *WatchCmd) Run(ctx context.Context) error {
	cl := c.client()
	after := c.AfterRevision
	for {
		doc, err := waitResult(ctx, cl, c.ID, after)
		if err != nil {
			return err
		}
		if doc.Revision > after {
			if c.JSON {
				if err := json.NewEncoder(stdout).Encode(doc); err != nil {
					return err
				}
			} else if r := doc.Result; r != nil {
				line := fmt.Sprintf("rev %d %s (%s)", r.Revision, r.Status, r.Reason)
				if r.ValidUntil != nil {
					line += " until " + r.ValidUntil.Format(time.RFC3339)
				}
				_, _ = fmt.Fprintln(stdout, line)
			}
			after = doc.Revision
		}
		if doc.Terminal() {
			if !c.JSON {
				_, _ = fmt.Fprintf(stdout, "request %s\n", doc.State)
			}
			if code := exitCode(doc); code != 0 {
				exitFunc(code)
			}
			return nil
		}
	}
}

// WithdrawCmd withdraws a pending request.
type WithdrawCmd struct {
	APIFlags
	ID   string `arg:""`
	Note string `help:"Why"`
}

// Run implements withdraw.
func (c *WithdrawCmd) Run(ctx context.Context) error {
	doc, err := c.client().Withdraw(ctx, c.ID, c.Note)
	if err != nil {
		return err
	}
	return printDoc(doc, false)
}

// CloseCmd closes a resolved request.
type CloseCmd struct {
	APIFlags
	ID      string `arg:""`
	ActedOn int    `help:"Result revision acted on"`
	Note    string `help:"What was done"`
}

// Run implements close.
func (c *CloseCmd) Run(ctx context.Context) error {
	var acted *int
	if c.ActedOn > 0 {
		acted = &c.ActedOn
	}
	doc, err := c.client().Close(ctx, c.ID, acted, c.Note)
	if err != nil {
		return err
	}
	return printDoc(doc, false)
}

// InboxCmd lists requests waiting on the caller's vote.
type InboxCmd struct {
	APIFlags
	Wait bool `help:"Wait up to a minute for something to arrive"`
	JSON bool `name:"json" help:"Print full documents"`
}

// Run implements inbox.
func (c *InboxCmd) Run(ctx context.Context) error {
	var wait time.Duration
	if c.Wait {
		wait = server.MaxWait
	}
	docs, err := c.client().Inbox(ctx, wait)
	if err != nil {
		return err
	}
	if c.JSON {
		return json.NewEncoder(stdout).Encode(docs)
	}
	for _, d := range docs {
		_, _ = fmt.Fprintf(stdout, "%s  %s  %-6s  %s  (from %s)\n", d.ID, d.Code, d.Priority, d.Title, d.Client.Name)
	}
	return nil
}

// mySeatRev returns the current vote_rev of the caller's seat.
func mySeatRev(ctx context.Context, cl *client.Client, doc client.Doc) (int, error) {
	me, err := cl.Me(ctx)
	if err != nil {
		return 0, err
	}
	for _, st := range doc.Seats {
		mine := st.Assignee.ID == me.ID
		for _, c := range st.Chain {
			mine = mine || c.ID == me.ID
		}
		if mine {
			if st.Vote == nil {
				return 0, nil
			}
			return st.Vote.VoteRev, nil
		}
	}
	return 0, errors.New("you hold no seat on this request")
}

// VoteCmd approves or rejects (or changes a vote).
type VoteCmd struct {
	APIFlags
	ID        string   `arg:"" help:"Request id"`
	Choice    string   `arg:"" enum:"approve,reject" help:"approve or reject"`
	ScopeFile string   `type:"path" help:"Narrowed scope values JSON ({\"field\": value, ...}); omitted fields keep the requested value"`
	Set       []string `help:"Narrow one field: name=JSON (e.g. role=\"read\" or hosts=[\"db-2\"])"`
	Duration  string   `help:"For up to this long, from when enough people approve, e.g. 1h (at most what was requested)"`
	Until     string   `help:"Not past this time: 18:00, \"2026-12-18 18:00\" (local time) or RFC 3339"`
	Note      string   `help:"Note shown to everyone on the request"`
}

// Run implements vote.
func (c *VoteCmd) Run(ctx context.Context) error {
	cl := c.client()
	doc, err := cl.Get(ctx, c.ID, 0, 0)
	if err != nil {
		return err
	}
	rev, err := mySeatRev(ctx, cl, doc)
	if err != nil {
		return err
	}
	body := server.VoteBody{Choice: c.Choice, Duration: c.Duration, Note: c.Note, ExpectedVoteRev: rev}
	if body.Until, err = parseUntil(c.Until, time.Now()); err != nil {
		return err
	}
	b, err := readFileOrEmpty(c.ScopeFile)
	if err != nil {
		return err
	}
	if b != nil {
		if err := json.Unmarshal(b, &body.Scope); err != nil {
			return fmt.Errorf("scope file: %w", err)
		}
	}
	for _, kv := range c.Set {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !json.Valid([]byte(v)) {
			return fmt.Errorf("--set %q: want name=JSON", kv)
		}
		if body.Scope == nil {
			body.Scope = scope.Values{}
		}
		body.Scope[k] = json.RawMessage(v)
	}
	doc, err = cl.Vote(ctx, c.ID, body)
	if err != nil {
		return err
	}
	return printDoc(doc, false)
}

// EndCmd ends the caller's time-limited approval now.
type EndCmd struct {
	APIFlags
	ID   string `arg:"" help:"Request id"`
	Note string `help:"Why"`
}

// Run implements end.
func (c *EndCmd) Run(ctx context.Context) error {
	cl := c.client()
	doc, err := cl.Get(ctx, c.ID, 0, 0)
	if err != nil {
		return err
	}
	rev, err := mySeatRev(ctx, cl, doc)
	if err != nil {
		return err
	}
	doc, err = cl.Vote(ctx, c.ID, server.VoteBody{Choice: "approve", Duration: "0", Note: c.Note, ExpectedVoteRev: rev})
	if err != nil {
		return err
	}
	return printDoc(doc, false)
}

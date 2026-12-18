package ui

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/store"
)

// voteForm is the approval page's form as submitted, kept so a step-up
// can put it back.
type voteForm struct {
	Choice   string              `json:"choice"`
	Fields   map[string][]string `json:"fields"`
	Duration string              `json:"duration"`
	Custom   string              `json:"custom"`
	Until    string              `json:"until,omitempty"` // RFC 3339
	Note     string              `json:"note"`
	Rev      int                 `json:"rev"`
	// Err is why a vote recorded after a sign-in failed (shown with the
	// restored form).
	Err string `json:"err,omitempty"`
}

// untilInput is how a datetime-local field writes a time.
const untilInput = "2006-01-02T15:04"

func parseVoteForm(r *http.Request) voteForm {
	f := voteForm{Choice: r.PostFormValue("choice"), Duration: r.PostFormValue("duration"),
		Custom: strings.TrimSpace(r.PostFormValue("duration_custom")), Note: r.PostFormValue("note"),
		Fields: map[string][]string{}}
	// ui.js sends the time with its zone; without JavaScript the field is UTC.
	f.Until = r.PostFormValue("until_utc")
	if f.Until == "" {
		f.Until = strings.TrimSpace(r.PostFormValue("until"))
		if _, err := time.Parse(untilInput, f.Until); err == nil {
			f.Until += ":00Z"
		}
	}
	f.Rev, _ = strconv.Atoi(r.PostFormValue("rev"))
	for k, v := range r.PostForm {
		if name, ok := strings.CutPrefix(k, "f."); ok {
			f.Fields[name] = v
		}
	}
	return f
}

// input converts the form into a store vote. Fields the form leaves out
// keep the requested value; text fields are read-only.
func (f voteForm) input(req store.Request, actorID string) (store.VoteInput, error) {
	in := store.VoteInput{RequestID: req.ID, ActorID: actorID, Note: strings.TrimSpace(f.Note), ExpectedRev: f.Rev}
	switch f.Choice {
	case "approve":
		in.Approve = true
	case "reject":
		return in, nil
	case "end":
		in.Approve, in.EndNow = true, true
	default:
		return in, errBadRequest("Choose approve or reject.")
	}
	vals := scope.Values{}
	for _, fd := range req.Scope.Fields {
		got := f.Fields[fd.Name]
		var v any
		switch fd.Type {
		case scope.TypeSet:
			if got == nil {
				got = []string{}
			}
			v = got
		case scope.TypeLevel:
			if len(got) != 1 {
				continue
			}
			v = got[0]
		case scope.TypeNumber:
			if len(got) != 1 || got[0] == "" {
				continue
			}
			n, err := strconv.ParseFloat(got[0], 64)
			if err != nil {
				return in, errBadRequest(fd.Name + ": not a number")
			}
			v = n
		case scope.TypeFlag:
			v = len(got) > 0 && got[len(got)-1] == "on"
		default:
			continue
		}
		b, _ := json.Marshal(v)
		vals[fd.Name] = b
	}
	in.Scope = vals
	if in.EndNow {
		return in, nil
	}
	d := f.Duration
	if d == "custom" {
		d = f.Custom
	}
	if d != "" && d != "requested" {
		dur, err := time.ParseDuration(d)
		if err != nil || dur <= 0 {
			return in, errBadRequest("Duration must be like 90m, 4h or 2h30m.")
		}
		in.Duration = &dur
	}
	if f.Until != "" {
		t, err := time.Parse(time.RFC3339, f.Until)
		if err != nil {
			return in, errBadRequest("\"Not past\" must be a date and time.")
		}
		in.Until = &t
	}
	return in, nil
}

// fieldView is one scope field on the approval page.
type fieldView struct {
	Field     scope.Field
	Help      string
	Items     []itemView  // set
	Levels    []levelView // level
	Number    string      // number: the value to show
	Max       string      // number: requested
	Flag      bool        // flag: checked
	FlagAsked bool        // flag: requested true
	Text      string      // text
	Granted   string      // what the current result grants, if it differs
}

type itemView struct {
	Key, Label, Description string
	Checked                 bool
}

type levelView struct {
	Value    string
	Selected bool
}

func decodeStrings(b json.RawMessage) []string {
	var s []string
	if json.Unmarshal(b, &s) == nil {
		return s
	}
	var one string
	if json.Unmarshal(b, &one) == nil {
		return []string{one}
	}
	return nil
}

// fields builds the editors: requested values, overridden by my current
// vote, overridden by a restored form.
func fields(req store.Request, mine *store.VoteDoc, form *voteForm) []fieldView {
	var out []fieldView
	for _, fd := range req.Scope.Fields {
		cur := fd.Requested
		if mine != nil && mine.Choice == "approve" {
			if v, ok := mine.Scope[fd.Name]; ok {
				cur = v
			}
		}
		chosen := decodeStrings(cur)
		if form != nil {
			if v, ok := form.Fields[fd.Name]; ok || fd.Type == scope.TypeSet || fd.Type == scope.TypeFlag {
				chosen = v
			}
		}
		fv := fieldView{Field: fd}
		switch fd.Type {
		case scope.TypeSet:
			asked := decodeStrings(fd.Requested)
			for _, it := range fd.Items {
				if !contains(asked, it.Key) {
					continue
				}
				fv.Items = append(fv.Items, itemView{Key: it.Key, Label: it.Label, Description: it.Description,
					Checked: contains(chosen, it.Key)})
			}
		case scope.TypeLevel:
			asked := decodeStrings(fd.Requested)
			for _, l := range fd.Values {
				fv.Levels = append(fv.Levels, levelView{Value: l, Selected: len(chosen) == 1 && chosen[0] == l})
				if len(asked) == 1 && l == asked[0] {
					break // never offer more than was asked
				}
			}
		case scope.TypeNumber:
			fv.Max = strings.Trim(string(fd.Requested), `"`)
			fv.Number = strings.Trim(string(cur), `"`)
			if form != nil && len(chosen) == 1 {
				fv.Number = chosen[0]
			}
		case scope.TypeFlag:
			var asked, on bool
			_ = json.Unmarshal(fd.Requested, &asked)
			_ = json.Unmarshal(cur, &on)
			if form != nil {
				on = len(chosen) > 0 && chosen[len(chosen)-1] == "on"
			}
			fv.FlagAsked, fv.Flag = asked, on
		case scope.TypeText:
			_ = json.Unmarshal(fd.Requested, &fv.Text)
		}
		if req.Result != nil && req.Result.Status == "approved" {
			if g, ok := req.Result.Scope[fd.Name]; ok && string(g) != string(fd.Requested) {
				fv.Granted = strings.Join(decodeStrings(g), ", ")
				if fv.Granted == "" {
					fv.Granted = string(g)
				}
			}
		}
		out = append(out, fv)
	}
	return out
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// presets are the duration buttons, up to the requested duration.
func presets(req store.Request) []string {
	all := []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour, 8 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour}
	var max time.Duration
	if req.Duration != nil {
		max = time.Duration(req.Duration.Requested)
	}
	var out []string
	for _, d := range all {
		if max > 0 && d >= max {
			break
		}
		out = append(out, strings.TrimSuffix(strings.TrimSuffix(d.String(), "0s"), "0m"))
	}
	return out
}

type requestPage struct {
	R         store.Request
	Mine      *store.Seat
	MyVote    *store.VoteDoc
	CanVote   bool
	CanEscal  bool
	IsAsker   bool
	Fields    []fieldView
	Presets   []string
	Requested string
	Until     *time.Time // the form's "not past", if any
	Form      *voteForm
	StepUp    time.Duration // the sign-in age voting needs (0: none)
	StaleAuth bool          // voting will ask for a fresh sign-in
	Now       time.Time
	Grant     *store.Grant
	Workflow  *store.Instance // the instance behind a workflow-backed request
	Requester bool            // the viewer filed this case
	Admin     bool
	CSRF      string
	ShowCode  bool
	Error     string
}

func (u *UI) loadPage(r *http.Request, rc *reqCtx, form *voteForm) (*requestPage, error) {
	req, err := u.srv.Visible(r.Context(), rc.P, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	pg := &requestPage{R: req, Now: u.st.Now(), Form: form, ShowCode: true}
	if form != nil && form.Err != "" {
		pg.Error = form.Err
	}
	for i := range req.Seats {
		s := &req.Seats[i]
		if s.Assignee.ID == rc.P.ID {
			pg.Mine = s
			pg.MyVote = s.Vote
			pg.CanVote = !req.Terminal() && (req.State == "pending" || req.Revisable)
			pg.CanEscal = req.State == "pending" && s.Owner.ID != rc.P.ID
			break
		}
	}
	pg.IsAsker = req.RequestedBy != nil && req.RequestedBy.ID == rc.P.ID
	pg.Fields = fields(req, pg.MyVote, form)
	pg.Presets = presets(req)
	if req.Duration != nil && req.Duration.Requested > 0 {
		pg.Requested = formatDuration(time.Duration(req.Duration.Requested))
	}
	if form != nil {
		if t, err := time.Parse(time.RFC3339, form.Until); err == nil {
			pg.Until = &t
		}
	}
	if age := store.StepUpAge(&req, u.srv.MaxAuthAge()); age > 0 {
		pg.StepUp = age
		pg.StaleAuth = pg.Now.Sub(rc.Sess.AuthTime) > age
	}
	if in, ok, err := u.st.InstanceForRequest(r.Context(), req.ID); err == nil && ok {
		pg.Workflow = &in
		if g, err := u.st.GrantFor(r.Context(), req.ID); err == nil {
			pg.Grant = &g
		}
	}
	pg.Requester = req.RequestedBy != nil && req.RequestedBy.ID == rc.P.ID
	pg.Admin = rc.has(store.RoleAdmin)
	pg.CSRF = rc.CSRF
	return pg, nil
}

func (u *UI) handleRequest(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	pg, err := u.loadPage(r, rc, u.takeRestore(r, rc))
	if err != nil {
		return err
	}
	u.render(w, r, rc, "request", pg.R.Title, pg)
	return nil
}

// handlePanel is the live part of the page (htmx polls it).
func (u *UI) handlePanel(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	pg, err := u.loadPage(r, rc, nil)
	if err != nil {
		return err
	}
	return u.renderFragment(w, "request", "live", pg)
}

func (u *UI) handleVote(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := r.ParseForm(); err != nil {
		return errBadRequest("bad form")
	}
	req, err := u.srv.Visible(r.Context(), rc.P, r.PathValue("id"))
	if err != nil {
		return err
	}
	form := parseVoteForm(r)
	in, err := form.input(req, rc.P.ID)
	if err != nil {
		return u.redisplay(w, r, rc, form, err)
	}
	at := rc.Sess.AuthTime
	in.AuthTime, in.MaxAuthAge = &at, u.srv.MaxAuthAge()
	_, err = u.st.Vote(r.Context(), in)
	var need *store.EvidenceNeeded
	if errors.As(err, &need) {
		// Verified approval: sign in again for this vote; the callback
		// records it with the ID token as evidence (spec §9.6).
		u.srv.Metrics().Inc("approval_step_up_total", "result", "evidence")
		u.startSignIn(w, r, "/r/"+req.ID, flowPayload{MaxAge: evidenceAuthAge, Restore: &form, HumanID: rc.P.ID,
			Evidence: true, Nonce: need.Nonce, RequestID: req.ID})
		return nil
	}
	if errors.Is(err, store.ErrStepUp) {
		u.srv.Metrics().Inc("approval_step_up_total", "result", "required")
		u.startSignIn(w, r, "/r/"+req.ID, flowPayload{MaxAge: store.StepUpAge(&req, u.srv.MaxAuthAge()),
			Restore: &form, HumanID: rc.P.ID})
		return nil
	}
	if err != nil {
		return u.redisplay(w, r, rc, form, err)
	}
	u.srv.Wake("req:" + req.ID)
	http.Redirect(w, r, "/r/"+req.ID, http.StatusSeeOther)
	return nil
}

// redisplay shows the page again with the form as submitted and the error.
func (u *UI) redisplay(w http.ResponseWriter, r *http.Request, rc *reqCtx, form voteForm, err error) error {
	pg, lerr := u.loadPage(r, rc, &form)
	if lerr != nil {
		return lerr
	}
	var ue *uiError
	msg := err.Error()
	status := http.StatusUnprocessableEntity
	switch {
	case errors.As(err, &ue):
		status = ue.status
	case errors.Is(err, store.ErrVoteConflict):
		status, msg = http.StatusConflict, "Someone else changed this seat's vote while you were looking. Review it and vote again."
	case errors.Is(err, store.ErrClosed):
		status, msg = http.StatusConflict, "This request can no longer be voted on."
	case errors.Is(err, scope.ErrWidened), errors.Is(err, scope.ErrDurationTooLong), errors.Is(err, store.ErrInvalid):
	default:
		return err
	}
	pg.Error = msg
	w.WriteHeader(status)
	u.render(w, r, rc, "request", pg.R.Title, pg)
	return nil
}

func (u *UI) handleDelegate(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	to := strings.TrimSpace(r.PostFormValue("to"))
	if to == "" {
		return errBadRequest("Name someone to delegate to.")
	}
	req, err := u.st.Delegate(r.Context(), rc.P, r.PathValue("id"), to, r.PostFormValue("note"))
	if err != nil {
		return err
	}
	u.srv.Wake("req:" + req.ID)
	http.Redirect(w, r, "/r/"+req.ID, http.StatusSeeOther)
	return nil
}

func (u *UI) handleEscalate(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	req, err := u.st.Escalate(r.Context(), rc.P, r.PathValue("id"), r.PostFormValue("note"))
	if err != nil {
		return err
	}
	u.srv.Wake("req:" + req.ID)
	http.Redirect(w, r, "/r/"+req.ID, http.StatusSeeOther)
	return nil
}

// handleDone relinquishes the requester's grant ("I'm done").
func (u *UI) handleDone(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	req, err := u.st.Relinquish(r.Context(), rc.P, r.PathValue("id"))
	if err != nil {
		return err
	}
	u.srv.Wake("req:" + req.ID)
	http.Redirect(w, r, "/r/"+req.ID, http.StatusSeeOther)
	return nil
}

// handleRetryGrant re-queues a failed grant.
func (u *UI) handleRetryGrant(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	id := r.PathValue("id")
	if err := u.st.RetryGrant(r.Context(), rc.P, rc.has(store.RoleAdmin), id); err != nil {
		return err
	}
	http.Redirect(w, r, "/r/"+id, http.StatusSeeOther)
	return nil
}

// handleInbox lists the requests that concern the human (spec §8.3).
func (u *UI) handleInbox(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	tab := r.URL.Query().Get("tab")
	var list []store.Request
	var err error
	var next string
	const page = 50
	before := r.URL.Query().Get("before")
	switch tab {
	case "delegated":
		list, err = u.st.DelegatedOut(r.Context(), rc.P.ID, before, page)
	case "open":
		list, err = u.st.OpenForActor(r.Context(), rc.P.ID, before, page)
	case "history":
		list, err = u.st.VoteHistory(r.Context(), rc.P.ID, before, page)
	default:
		tab = "pending"
		list, err = u.st.Inbox(r.Context(), rc.P.ID)
	}
	if err != nil {
		return err
	}
	if tab != "pending" && len(list) == page {
		next = list[len(list)-1].ID
	}
	u.render(w, r, rc, "inbox", "Inbox", map[string]any{"Tab": tab, "List": list, "Next": next,
		"Now": u.st.Now(), "Me": rc.P.ID})
	return nil
}

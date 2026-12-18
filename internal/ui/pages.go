package ui

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/store"
)

func (u *UI) mountPages(mux *http.ServeMux, page func(handler) http.Handler) {
	// Notifications (spec §8.1).
	mux.Handle("GET /notifications", page(u.handleNotifications))
	mux.Handle("POST /notifications/add", page(u.handleChannelAdd))
	mux.Handle("POST /notifications/fyi", page(u.handleFYI))
	mux.Handle("POST /notifications/{id}/{verb}", page(u.handleChannelVerb))
	// Delegations.
	mux.Handle("GET /my/delegations", page(u.handleDelegations))
	mux.Handle("POST /my/delegations/new", page(u.handleDelegationNew))
	mux.Handle("POST /my/delegations/{id}/revoke", page(u.handleDelegationRevoke))
	// Standing requests and cases.
	mux.Handle("GET /standing-requests", page(u.handleStandingList))
	mux.Handle("GET /standing-requests/new", page(u.handleStandingForm))
	mux.Handle("POST /standing-requests/new", page(u.handleStandingCreate))
	mux.Handle("GET /standing-requests/{key}", page(u.handleStandingDetail))
	mux.Handle("POST /standing-requests/{key}/edit", page(u.handleStandingEdit))
	mux.Handle("POST /standing-requests/{key}/archive", page(u.handleStandingArchive))
	mux.Handle("GET /s/{key}/new", page(u.handleCaseForm))
	mux.Handle("POST /s/{key}/new", page(u.handleCaseCreate))
	// Clients.
	mux.Handle("GET /clients", page(u.handleClients))
	mux.Handle("POST /clients/new", page(u.handleClientNew))
	mux.Handle("POST /clients/accept", page(u.handleClientAccept))
	mux.Handle("POST /clients/{name}/{verb}", page(u.handleClientVerb))
	// Administration.
	mux.Handle("GET /actors", page(u.handleActors))
	mux.Handle("POST /actors/{id}/state", page(u.handleActorState))
	mux.Handle("POST /actors/{id}/role", page(u.handleActorRole))
	mux.Handle("GET /audit", page(u.handleAudit))
	mux.Handle("GET /dashboard", page(u.handleDashboard))
	mux.Handle("GET /executors", page(u.handleExecutors))
	mux.Handle("POST /executors/{id}", page(u.handleExecutorVerb))
}

// back redirects to a page after a change, with an optional notice.
func back(w http.ResponseWriter, r *http.Request, path, notice string) error {
	if notice != "" {
		path += "?notice=" + url.QueryEscape(notice)
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
	return nil
}

func notice(r *http.Request) string {
	n := r.URL.Query().Get("notice")
	if len(n) > 200 {
		n = n[:200]
	}
	return n
}

// ---- Notifications ----

func (u *UI) notificationsPage(w http.ResponseWriter, r *http.Request, rc *reqCtx, extra map[string]any) error {
	cs, err := u.st.Channels(r.Context(), rc.P.ID)
	if err != nil {
		return err
	}
	data := map[string]any{"Channels": cs, "Notice": notice(r)}
	for k, v := range extra {
		data[k] = v
	}
	u.render(w, r, rc, "notifications", "Notifications", data)
	return nil
}

func (u *UI) handleNotifications(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	return u.notificationsPage(w, r, rc, nil)
}

func quietFrom(r *http.Request) *store.Quiet {
	s, e := r.PostFormValue("quiet_start"), r.PostFormValue("quiet_end")
	if s == "" && e == "" {
		return &store.Quiet{}
	}
	return &store.Quiet{Start: s, End: e, TZ: strings.TrimSpace(r.PostFormValue("tz"))}
}

func (u *UI) handleChannelAdd(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	summary := r.PostFormValue("summary") == "on"
	in := store.ChannelInput{Kind: r.PostFormValue("kind"), Address: r.PostFormValue("address"),
		MinPriority: r.PostFormValue("min_priority"), IncludeSummary: &summary, Quiet: quietFrom(r)}
	if in.Quiet.Start == "" {
		in.Quiet = nil
	}
	if in.Kind == store.ChanWebhook {
		if _, err := u.srv.Guard().CheckURL(in.Address); err != nil {
			return u.notificationsPage(w, r, rc, map[string]any{"Error": err.Error()})
		}
	}
	c, secret, err := u.st.CreateChannel(r.Context(), rc.P.ID, in)
	if errors.Is(err, store.ErrInvalid) || errors.Is(err, store.ErrConflict) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		return u.notificationsPage(w, r, rc, map[string]any{"Error": err.Error()})
	}
	if err != nil {
		return err
	}
	msg := "Added."
	switch {
	case c.Verified:
		msg = "Added and verified."
	case c.Kind == store.ChanSignal:
		msg = "Added. Enter the code sent to you by Signal."
	case c.Kind == store.ChanEmail:
		msg = "Added. Open the link in the email to confirm it."
	case c.Kind == store.ChanWebhook:
		msg = "Added. The webhook confirms by echoing the challenge it receives."
	}
	if secret != "" {
		return u.notificationsPage(w, r, rc, map[string]any{"Secret": secret, "Notice": msg})
	}
	return back(w, r, "/notifications", msg)
}

func (u *UI) handleChannelVerb(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	id := r.PathValue("id")
	var err error
	msg := ""
	switch r.PathValue("verb") {
	case "code":
		err, msg = u.st.VerifyChannel(r.Context(), rc.P.ID, id, r.PostFormValue("code")), "Verified."
	case "resend":
		err, msg = u.st.ResendVerification(r.Context(), rc.P.ID, id), "A new code is on its way."
	case "test":
		err, msg = u.st.TestChannel(r.Context(), rc.P.ID, id), "Test notification sent."
	case "delete":
		err, msg = u.st.DeleteChannel(r.Context(), rc.P.ID, id), "Removed."
	case "settings":
		summary, enabled := r.PostFormValue("summary") == "on", r.PostFormValue("enabled") == "on"
		_, err = u.st.UpdateChannel(r.Context(), rc.P.ID, id, store.ChannelInput{MinPriority: r.PostFormValue("min_priority"),
			IncludeSummary: &summary, Enabled: &enabled, Quiet: quietFrom(r)})
		msg = "Saved."
	default:
		return store.ErrNotFound
	}
	if errors.Is(err, store.ErrInvalid) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		return u.notificationsPage(w, r, rc, map[string]any{"Error": err.Error()})
	}
	if err != nil {
		return err
	}
	return back(w, r, "/notifications", msg)
}

func (u *UI) handleFYI(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := u.st.SetResultFYI(r.Context(), rc.P.ID, r.PostFormValue("result_fyi")); err != nil {
		return err
	}
	return back(w, r, "/notifications", "Saved.")
}

// ---- Delegations ----

func (u *UI) handleDelegations(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	ds, err := u.st.Delegations(r.Context(), rc.P.ID)
	if err != nil {
		return err
	}
	var out, in []store.Delegation
	for _, d := range ds {
		if d.Delegator.ID == rc.P.ID {
			out = append(out, d)
		} else {
			in = append(in, d)
		}
	}
	sts, err := u.st.ListStanding(r.Context(), rc.P)
	if err != nil {
		return err
	}
	var mine []store.StandingRequest
	for _, st := range sts {
		for _, m := range st.Panel {
			if m.ID == rc.P.ID && !st.Archived {
				mine = append(mine, st)
			}
		}
	}
	u.render(w, r, rc, "delegations", "Delegations", map[string]any{"Out": out, "In": in, "Panels": mine, "Notice": notice(r)})
	return nil
}

func (u *UI) handleDelegationNew(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if _, err := u.st.DelegateStanding(r.Context(), rc.P, r.PostFormValue("standing"), strings.TrimSpace(r.PostFormValue("to")),
		r.PostFormValue("note")); err != nil {
		return err
	}
	return back(w, r, "/my/delegations", "Delegated.")
}

func (u *UI) handleDelegationRevoke(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := u.st.RevokeDelegation(r.Context(), rc.P, r.PathValue("id")); err != nil {
		return err
	}
	return back(w, r, "/my/delegations", "Revoked.")
}

// ---- Standing requests ----

func (u *UI) visibleStanding(r *http.Request, rc *reqCtx, key string) (store.StandingRequest, error) {
	sts, err := u.st.ListStanding(r.Context(), rc.P)
	if err != nil {
		return store.StandingRequest{}, err
	}
	for _, st := range sts {
		if st.Key == key {
			return st, nil
		}
	}
	return store.StandingRequest{}, store.ErrNotFound
}

func (u *UI) handleStandingList(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	sts, err := u.st.ListStanding(r.Context(), rc.P)
	if err != nil {
		return err
	}
	u.render(w, r, rc, "standing", "Standing requests", map[string]any{"List": sts, "Me": rc.P.ID, "Notice": notice(r)})
	return nil
}

func (u *UI) handleStandingDetail(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	st, err := u.visibleStanding(r, rc, r.PathValue("key"))
	if err != nil {
		return err
	}
	in := store.StandingInput{Panel: refNames(st.Panel), Quorum: st.Quorum, Veto: &st.Veto,
		MinHumanApprovals: st.MinHumanApprovals, Title: st.Title, Question: st.Question, Description: st.Description,
		Scope: st.Scope, Duration: st.Duration, DefaultExpiry: st.DefaultExpiry, FreshAuth: st.FreshAuthJSON,
		Requesters: st.Requesters, Workflow: st.Workflow}
	policy, _ := json.MarshalIndent(in, "", "  ")
	u.render(w, r, rc, "standing_detail", st.Key, map[string]any{"S": st, "Owner": st.Owner.ID == rc.P.ID,
		"Policy": string(policy), "Notice": notice(r)})
	return nil
}

func refNames(rs []store.Ref) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Name
	}
	return out
}

const standingExample = `{
  "client": "deploy-broker",
  "key": "prod-sudo",
  "title": "sudo on production",
  "question": "Allow sudo?",
  "panel": ["alice", "bob"],
  "quorum": 1,
  "scope": {"fields": [
    {"name": "hosts", "type": "set", "items": [{"key": "db-1"}, {"key": "db-2"}], "requested": ["db-1", "db-2"]}
  ]},
  "duration": {"requested": "4h", "required": true},
  "requesters": {"humans": ["*"]}
}`

func (u *UI) handleStandingForm(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	u.render(w, r, rc, "standing_new", "New standing request", map[string]any{"Policy": standingExample})
	return nil
}

func (u *UI) handleStandingCreate(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	policy := r.PostFormValue("policy")
	var in store.StandingInput
	err := json.Unmarshal([]byte(policy), &in)
	if err == nil {
		var st store.StandingRequest
		st, err = u.st.CreateStanding(r.Context(), rc.P, in)
		if err == nil {
			return back(w, r, "/standing-requests/"+st.Key, "Created.")
		}
	}
	if !isUserError(err) {
		return err
	}
	w.WriteHeader(http.StatusUnprocessableEntity)
	u.render(w, r, rc, "standing_new", "New standing request", map[string]any{"Policy": policy, "Error": err.Error()})
	return nil
}

func isUserError(err error) bool {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	return errors.As(err, &se) || errors.As(err, &te) || errors.Is(err, store.ErrInvalid) || errors.Is(err, store.ErrConflict) ||
		errors.Is(err, store.ErrNotAccepted) || errors.Is(err, scope.ErrInvalidSchema) || errors.Is(err, store.ErrNotEnoughApprovers)
}

func (u *UI) handleStandingEdit(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	key := r.PathValue("key")
	var in store.StandingInput
	err := json.Unmarshal([]byte(r.PostFormValue("policy")), &in)
	if err == nil {
		_, err = u.st.UpdateStanding(r.Context(), rc.P, key, in)
	}
	if err != nil {
		if !isUserError(err) {
			return err
		}
		return back(w, r, "/standing-requests/"+url.PathEscape(key), "Not saved: "+err.Error())
	}
	return back(w, r, "/standing-requests/"+url.PathEscape(key), "Saved.")
}

func (u *UI) handleStandingArchive(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := u.st.ArchiveStanding(r.Context(), rc.P, r.PathValue("key")); err != nil {
		return err
	}
	return back(w, r, "/standing-requests", "Archived.")
}

// ---- Cases: /s/{key}/new (spec §9.3) ----

func (u *UI) casePage(w http.ResponseWriter, r *http.Request, rc *reqCtx, st store.StandingRequest, form *voteForm, errMsg string) {
	req := store.Request{Scope: st.Scope, Duration: st.Duration}
	var fs []fieldView
	needKey := false
	for _, f := range fields(req, nil, form) {
		if f.Field.Name == store.PublicKeyField {
			needKey = true
			continue
		}
		fs = append(fs, f)
	}
	data := map[string]any{"S": st, "Fields": fs, "Presets": presets(req), "NeedKey": needKey, "Form": form, "Error": errMsg,
		"Max": ""}
	if st.Duration != nil && st.Duration.Requested > 0 {
		data["Max"] = formatDuration(time.Duration(st.Duration.Requested))
	}
	if form != nil {
		data["Justification"] = form.Note
		data["PublicKey"] = r.PostFormValue("public_key")
		if t, err := time.Parse(time.RFC3339, form.Until); err == nil {
			data["Until"] = &t
		}
	}
	u.render(w, r, rc, "case", "Request "+st.Title, data)
}

func (u *UI) handleCaseForm(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	st, err := u.visibleStanding(r, rc, r.PathValue("key"))
	if err != nil || st.Archived || st.Requesters == nil {
		return store.ErrNotFound
	}
	u.casePage(w, r, rc, st, nil, "")
	return nil
}

func (u *UI) handleCaseCreate(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	st, err := u.visibleStanding(r, rc, r.PathValue("key"))
	if err != nil || st.Archived || st.Requesters == nil {
		return store.ErrNotFound
	}
	form := parseVoteForm(r)
	form.Choice = "approve"
	form.Note = r.PostFormValue("justification")
	in, err := form.input(store.Request{Scope: st.Scope, Duration: st.Duration}, rc.P.ID)
	if err != nil {
		u.casePage(w, r, rc, st, &form, err.Error())
		return nil
	}
	nr := store.NewRequest{Standing: st.Key, Justification: strings.TrimSpace(form.Note), Scope: store.ValuesScope(in.Scope),
		PublicKey: strings.TrimSpace(r.PostFormValue("public_key"))}
	if in.Duration != nil || in.Until != nil {
		nr.Duration = &scope.DurationPolicy{Until: in.Until}
		if in.Duration != nil {
			nr.Duration.Requested = scope.Duration(*in.Duration)
		}
	}
	req, _, err := u.st.FileCase(r.Context(), rc.P, st.Key, nr, r.PostFormValue("idem"))
	if err != nil {
		if !isUserError(err) && !errors.Is(err, scope.ErrWidened) && !errors.Is(err, scope.ErrDurationTooLong) {
			return err
		}
		w.WriteHeader(http.StatusUnprocessableEntity)
		u.casePage(w, r, rc, st, &form, err.Error())
		return nil
	}
	return back(w, r, "/r/"+req.ID, "")
}

// ---- Clients ----

func (u *UI) clientsPage(w http.ResponseWriter, r *http.Request, rc *reqCtx, extra map[string]any) error {
	owned, err := u.st.ClientsOwnedBy(r.Context(), rc.P.ID)
	if err != nil {
		return err
	}
	accepted, err := u.st.AcceptedClients(r.Context(), rc.P.ID)
	if err != nil {
		return err
	}
	data := map[string]any{"Owned": owned, "Accepted": accepted, "Notice": notice(r), "Keyed": u.st.Sealer() != nil}
	for k, v := range extra {
		data[k] = v
	}
	u.render(w, r, rc, "clients", "Clients", data)
	return nil
}

func (u *UI) handleClients(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	return u.clientsPage(w, r, rc, nil)
}

func (u *UI) handleClientNew(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	name := strings.TrimSpace(r.PostFormValue("name"))
	c, tok, err := u.st.CreateOwnClient(r.Context(), rc.P, name)
	if isUserError(err) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		return u.clientsPage(w, r, rc, map[string]any{"Error": err.Error()})
	}
	if err != nil {
		return err
	}
	return u.clientsPage(w, r, rc, map[string]any{"Token": tok, "TokenFor": c.Name})
}

func (u *UI) handleClientAccept(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := u.st.AcceptClientAs(r.Context(), rc.P, strings.TrimSpace(r.PostFormValue("name"))); err != nil {
		if isUserError(err) {
			return back(w, r, "/clients", "No such client.")
		}
		return err
	}
	return back(w, r, "/clients", "Accepted.")
}

func (u *UI) handleClientVerb(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	name := r.PathValue("name")
	switch r.PathValue("verb") {
	case "unaccept":
		if err := u.st.UnacceptClient(r.Context(), rc.P, name); err != nil {
			return err
		}
		return back(w, r, "/clients", "You no longer accept requests from "+name+".")
	case "revoke":
		if err := u.st.RevokeClient(r.Context(), rc.P, name); err != nil {
			return err
		}
		return back(w, r, "/clients", "Revoked "+name+".")
	case "callbacks":
		var allow []string
		for _, l := range strings.Split(r.PostFormValue("allow"), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				allow = append(allow, l)
			}
		}
		cfg, err := u.st.SetCallbacks(r.Context(), rc.P, name, allow, r.PostFormValue("rotate") == "on")
		if isUserError(err) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return u.clientsPage(w, r, rc, map[string]any{"Error": err.Error()})
		}
		if err != nil {
			return err
		}
		if cfg.Secret != "" {
			return u.clientsPage(w, r, rc, map[string]any{"CallbackSecret": cfg.Secret, "TokenFor": name})
		}
		return back(w, r, "/clients", "Saved.")
	}
	return store.ErrNotFound
}

// ---- Administration ----

func (u *UI) requireRole(rc *reqCtx, role string) error {
	if !rc.has(role) {
		return store.ErrNotFound // like the API: admin pages don't exist for others
	}
	return nil
}

func (u *UI) handleActors(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := u.requireRole(rc, store.RoleActorAdmin); err != nil {
		return err
	}
	state := r.URL.Query().Get("state")
	const page = 100
	list, err := u.st.ListActors(r.Context(), state, r.URL.Query().Get("after"), page)
	if err != nil {
		return err
	}
	next := ""
	if len(list) == page {
		next = list[len(list)-1].Name
	}
	u.render(w, r, rc, "actors", "Actors", map[string]any{"List": list, "State": state, "Next": next,
		"Admin": rc.has(store.RoleAdmin), "Me": rc.P.ID, "Notice": notice(r),
		"Roles": []string{store.RoleAdmin, store.RoleActorAdmin, store.RoleViewAll}})
	return nil
}

func (u *UI) handleActorState(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := u.requireRole(rc, store.RoleActorAdmin); err != nil {
		return err
	}
	id, verb := r.PathValue("id"), r.PostFormValue("verb")
	if id == rc.P.ID {
		return errForbidden("You can't change your own state.")
	}
	if u.st.HasRole(r.Context(), id, store.RoleAdmin) && !rc.has(store.RoleAdmin) {
		return errForbidden("Only an admin may change an admin's state.")
	}
	if _, err := u.st.SetActorState(r.Context(), rc.P.By(), id, verb); err != nil {
		return err
	}
	return back(w, r, "/actors?state="+url.QueryEscape(r.PostFormValue("state")), "Done.")
}

func (u *UI) handleActorRole(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := u.requireRole(rc, store.RoleAdmin); err != nil {
		return err
	}
	id, role := r.PathValue("id"), r.PostFormValue("role")
	var err error
	if r.PostFormValue("op") == "revoke" {
		if id == rc.P.ID && role == store.RoleAdmin {
			return errForbidden("You can't remove your own admin role.")
		}
		err = u.st.RevokeRole(r.Context(), rc.P.By(), id, role)
	} else {
		err = u.st.GrantRole(r.Context(), rc.P.By(), id, role)
	}
	if err != nil {
		return err
	}
	return back(w, r, "/actors", "Roles changed.")
}

func (u *UI) handleAudit(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if !rc.has(store.RoleViewAll) {
		return store.ErrNotFound
	}
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	entries, next, err := u.st.AuditPage(r.Context(), q.Get("action"), q.Get("target"), before, 100)
	if err != nil {
		return err
	}
	u.render(w, r, rc, "audit", "Audit", map[string]any{"List": entries, "Next": next, "Action": q.Get("action"),
		"Target": q.Get("target")})
	return nil
}

func (u *UI) handleDashboard(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if !rc.has(store.RoleViewAll) {
		return store.ErrNotFound
	}
	st, err := u.st.Stats(r.Context())
	if err != nil {
		return err
	}
	u.render(w, r, rc, "dashboard", "Dashboard", map[string]any{"S": st,
		"Oldest": formatDuration(time.Duration(st.OldestPendingSec) * time.Second)})
	return nil
}

// ---- Executors and workflows (admin) ----

func (u *UI) handleExecutors(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := u.requireRole(rc, store.RoleAdmin); err != nil {
		return err
	}
	es, err := u.st.Executors(r.Context())
	if err != nil {
		return err
	}
	is, err := u.st.Instances(r.Context())
	if err != nil {
		return err
	}
	alarms, err := u.st.GrantAlarms(r.Context())
	if err != nil {
		return err
	}
	u.render(w, r, rc, "executors", "Executors", map[string]any{"Executors": es, "Instances": is, "Alarms": alarms,
		"Notice": notice(r)})
	return nil
}

func (u *UI) handleExecutorVerb(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := u.requireRole(rc, store.RoleAdmin); err != nil {
		return err
	}
	var groups []string
	if r.PostFormValue("groups") != "" || r.PostFormValue("verb") == "groups" {
		groups = append([]string{}, strings.FieldsFunc(r.PostFormValue("groups"), func(c rune) bool { return c == ',' || c == ' ' })...)
	}
	if _, err := u.st.SetExecutor(r.Context(), rc.P.By(), r.PathValue("id"), r.PostFormValue("verb"), groups); err != nil {
		if isUserError(err) {
			return back(w, r, "/executors", err.Error())
		}
		return err
	}
	return back(w, r, "/executors", "Done.")
}

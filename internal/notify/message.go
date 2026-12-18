package notify

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/deweysasser/authority-service/internal/store"
)

// Message is a rendered notification.
type Message struct {
	Subject string
	Text    string
	URL     string // the approval page (or the page the notice is about)
}

// clean strips control and format characters (header injection, terminal
// escapes, bidi overrides) and folds line breaks to spaces.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if unsafeRune(r) {
			return -1
		}
		return r
	}, s)
}

// cleanLines is clean that keeps line breaks.
func cleanLines(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if r == '\t' {
			return ' '
		}
		if unsafeRune(r) {
			return -1
		}
		return r
	}, s)
}

func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

func headline(n store.Notice) string {
	by := clean(n.By)
	switch n.Event {
	case store.NAssigned:
		return "Your approval is needed"
	case store.NDelegated:
		return by + " delegated a request to you"
	case store.NEscalated:
		return by + " handed a request back to you"
	case store.NReminder:
		if n.Note != "" {
			return "Reminder: your approval is needed (" + clean(n.Note) + ")"
		}
		return "Reminder: your approval is needed"
	case store.NResolvedWithoutYou:
		return "Decided without your vote: " + n.Status
	case store.NOverridden:
		return by + " changed your agent's vote to " + n.Status
	case store.NLapsing:
		return "An approval you gave ends soon"
	case store.NLapsed:
		return "An approval you gave has ended"
	case store.NWithdrawn:
		return "Withdrawn by the asker"
	case store.NExpired:
		return "Expired with no decision"
	case store.NClosed:
		return "Closed by the asker"
	case store.NResultFYI:
		return by + " voted " + n.Status + " on your seat"
	case store.NGrantActive:
		return "Access granted"
	case store.NGrantFailed:
		return "Granting access failed"
	case store.NRevokeFailed:
		return "URGENT: revoking access keeps failing"
	case store.NTest:
		return "Test notification"
	}
	return "Update"
}

// render builds the text of a notice: a summary and a link (spec §7.2).
func render(n store.Notice, publicURL string, includeSummary bool) Message {
	base := strings.TrimRight(publicURL, "/")
	m := Message{URL: base + "/inbox"}
	switch {
	case n.RequestID != "":
		m.URL = base + "/r/" + n.RequestID
	case n.Standing != "":
		m.URL = base + "/my/delegations"
	}
	head := headline(n)
	title := clean(n.Title)
	m.Subject = "[approval] " + head
	if title != "" {
		m.Subject += ": " + title
	}
	if n.Code != "" && n.Event != store.NVerify {
		m.Subject += " (" + n.Code + ")"
	}
	var b strings.Builder
	b.WriteString(head + "\n\n")
	if title != "" {
		b.WriteString(title)
		if n.Client != "" {
			b.WriteString(" — from " + clean(n.Client))
		}
		b.WriteString("\n")
	}
	var facts []string
	if n.Code != "" {
		facts = append(facts, "Code "+n.Code)
	}
	if n.Priority != "" && n.Priority != "normal" {
		facts = append(facts, "Priority "+n.Priority)
	}
	if n.Needed != "" && n.RequestID != "" {
		facts = append(facts, "Needs "+n.Needed)
	}
	if n.Duration != "" {
		facts = append(facts, "For up to "+n.Duration)
	}
	if n.Until != nil {
		facts = append(facts, "Not past "+n.Until.UTC().Format("2006-01-02 15:04Z"))
	}
	if n.ExpiresAt != nil && (n.Event == store.NAssigned || n.Event == store.NReminder || n.Event == store.NDelegated || n.Event == store.NEscalated) {
		facts = append(facts, "Expires "+n.ExpiresAt.UTC().Format("2006-01-02 15:04Z"))
	}
	if n.ValidUntil != nil && (n.Event == store.NLapsing || n.Event == store.NLapsed) {
		facts = append(facts, "Until "+n.ValidUntil.UTC().Format("2006-01-02 15:04Z"))
	}
	if len(facts) > 0 {
		b.WriteString(strings.Join(facts, " · ") + "\n")
	}
	if n.Note != "" && n.Event != store.NReminder {
		b.WriteString("Note: " + clean(n.Note) + "\n")
	}
	if includeSummary && n.Summary != "" {
		// The asker's words, fenced off from the service's own text.
		b.WriteString("\n" + clean(n.Client) + " says (not verified):\n")
		for _, l := range strings.Split(strings.TrimSpace(cleanLines(n.Summary)), "\n") {
			b.WriteString("> " + l + "\n")
		}
	}
	b.WriteString("\n" + m.URL + "\n")
	m.Text = b.String()
	return m
}

func verifyMessage(kind, code, publicURL, channelID string) Message {
	base := strings.TrimRight(publicURL, "/")
	switch kind {
	case store.ChanSignal:
		return Message{Subject: "Verification code", Text: fmt.Sprintf("Your approval verification code is %s. It expires in 15 minutes.", code)}
	default:
		u := fmt.Sprintf("%s/channels/%s/verify?code=%s", base, channelID, code)
		return Message{Subject: "[approval] Confirm this address", URL: u,
			Text: "Confirm this address for approval notifications by opening this link (you'll be asked to sign in):\n\n" + u +
				"\n\nIt expires in 24 hours. If you didn't ask for this, ignore this message.\n"}
	}
}

// inQuiet reports whether now falls in the channel's quiet window and, if
// so, when it ends.
func inQuiet(q *store.Quiet, now time.Time) (bool, time.Time) {
	if q == nil || q.Start == q.End {
		return false, time.Time{}
	}
	loc, err := time.LoadLocation(q.TZ)
	if err != nil {
		loc = time.UTC
	}
	st, err1 := time.Parse("15:04", q.Start)
	en, err2 := time.Parse("15:04", q.End)
	if err1 != nil || err2 != nil {
		return false, time.Time{}
	}
	l := now.In(loc)
	mins := l.Hour()*60 + l.Minute()
	s, e := st.Hour()*60+st.Minute(), en.Hour()*60+en.Minute()
	var in bool
	if s < e {
		in = mins >= s && mins < e
	} else {
		in = mins >= s || mins < e
	}
	if !in {
		return false, time.Time{}
	}
	end := time.Date(l.Year(), l.Month(), l.Day(), en.Hour(), en.Minute(), 0, 0, loc)
	if !end.After(l) {
		end = end.AddDate(0, 0, 1)
	}
	return true, end
}

package ui

import "fmt"

// helpText is every ⓘ popover's text, in one place (spec §8.1). A key a
// template uses but this map lacks fails rendering, which the page tests
// catch.
var helpText = map[string][2]string{
	"code":          {"Code", "Matches the code you were given with the link. If they differ, this is not the request you were told about."},
	"asker":         {"Asked by", "The client that filed this request, and the human who owns it. The text below is theirs, not this service's."},
	"requester":     {"For", "Who the access is for. They can't approve their own request."},
	"priority":      {"Priority", "How urgent the asker says this is."},
	"waiting":       {"Waiting since", "When the request was filed."},
	"expires":       {"Expires", "When the asker stops waiting. If nobody decides by then, the request expires; silence is never approval."},
	"quorum":        {"Needed", "How many approvals this request needs. With veto on, any reject rejects it."},
	"min_human":     {"Human approvals", "How many of the approvals must come from humans, not agents."},
	"scope":         {"What", "What is being asked for. You may narrow any field, never widen it."},
	"duration":      {"How long", "How long an approval lasts. You may shorten it, never lengthen it. It starts when you vote."},
	"note":          {"Note", "Shown to everyone on the request, including the asker."},
	"panel":         {"Panel", "Every seat, who it routes to and how they voted. Ballots are open."},
	"chain":         {"Chain", "Owner first, then each delegation, ending at who holds the seat now."},
	"result":        {"Result", "What is decided now. It can change until the asker closes the request."},
	"history":       {"History", "Every result revision. The asker is told of each one."},
	"valid_until":   {"Valid until", "When the approval ends on its own."},
	"delegate":      {"Delegate", "Hand your seat to someone else for this request. You can still vote it yourself."},
	"escalate":      {"Escalate", "Hand this seat back to the human above you, with a note."},
	"grant":         {"Grant", "What the workflow has carried out for this approval."},
	"workflow":      {"Workflow", "What carries out an approval: an executor installs it, changes it when the result changes, and takes it back when it ends."},
	"tab_pending":   {"Pending", "Requests waiting on your vote."},
	"tab_delegated": {"Delegated out", "Pending requests you delegated to someone else."},
	"tab_open":      {"Open", "Resolved requests that can still change, or whose approval still runs."},
	"tab_history":   {"History", "Requests you voted on."},
}

// helpItem is what the "help" template renders.
type helpItem struct{ ID, Label, Help string }

func help(key string) (helpItem, error) {
	h, ok := helpText[key]
	if !ok {
		return helpItem{}, fmt.Errorf("no help text for %q", key)
	}
	return helpItem{ID: "help-" + key, Label: h[0], Help: h[1]}, nil
}

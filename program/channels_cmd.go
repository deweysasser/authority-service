package program

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/deweysasser/authority-service/internal/store"
)

// ChannelsCmd manages my notification channels (spec §7.3).
type ChannelsCmd struct {
	List   ChannelsListCmd   `cmd:"" default:"withargs" help:"List my channels"`
	Add    ChannelsAddCmd    `cmd:"" help:"Add a channel (a verification code or link is sent to it)"`
	Verify ChannelsVerifyCmd `cmd:"" help:"Enter a channel's verification code"`
	Resend ChannelsResendCmd `cmd:"" help:"Send a new verification code"`
	Test   ChannelsTestCmd   `cmd:"" help:"Send a test notification"`
	Rm     ChannelsRmCmd     `cmd:"" help:"Remove a channel"`
}

// ChannelsListCmd lists channels.
type ChannelsListCmd struct {
	APIFlags
	JSON bool `name:"json"`
}

// Run implements channels list.
func (c *ChannelsListCmd) Run(ctx context.Context) error {
	var out struct {
		Channels []store.Channel `json:"channels"`
	}
	if err := c.client().Do(ctx, "GET", "/me/channels", nil, &out); err != nil {
		return err
	}
	if c.JSON {
		return json.NewEncoder(stdout).Encode(out.Channels)
	}
	for _, ch := range out.Channels {
		state := "verified"
		if !ch.Verified {
			state = "unverified"
		}
		if !ch.Enabled {
			state += ",disabled"
		}
		quiet := ""
		if ch.Quiet != nil {
			quiet = fmt.Sprintf(" quiet %s-%s %s", ch.Quiet.Start, ch.Quiet.End, ch.Quiet.TZ)
		}
		_, _ = fmt.Fprintf(stdout, "%s  %-7s %-30s %s min=%s%s\n", ch.ID, ch.Kind, ch.Address, state, ch.MinPriority, quiet)
	}
	return nil
}

// ChannelsAddCmd adds a channel.
type ChannelsAddCmd struct {
	APIFlags
	Kind        string `arg:"" enum:"email,signal,webhook" help:"email, signal or webhook"`
	Address     string `arg:"" help:"Email address, E.164 number, or https URL"`
	MinPriority string `enum:"low,normal,high" default:"low" help:"Skip notifications below this priority"`
	NoSummary   bool   `help:"Don't include the justification's first lines"`
	QuietStart  string `help:"Start of quiet hours (HH:MM); non-high notices wait"`
	QuietEnd    string `help:"End of quiet hours (HH:MM)"`
	TZ          string `default:"UTC" help:"Time zone of quiet hours"`
}

// Run implements channels add.
func (c *ChannelsAddCmd) Run(ctx context.Context) error {
	summary := !c.NoSummary
	in := store.ChannelInput{Kind: c.Kind, Address: c.Address, MinPriority: c.MinPriority, IncludeSummary: &summary}
	if c.QuietStart != "" || c.QuietEnd != "" {
		in.Quiet = &store.Quiet{Start: c.QuietStart, End: c.QuietEnd, TZ: c.TZ}
	}
	var out struct {
		Channel store.Channel `json:"channel"`
		Secret  string        `json:"secret"`
	}
	if err := c.client().Do(ctx, "POST", "/me/channels", in, &out); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, out.Channel.ID)
	if out.Secret != "" {
		_, _ = fmt.Fprintf(stderr, "Webhook signing secret (shown once): %s\n", out.Secret)
	}
	if !out.Channel.Verified {
		switch c.Kind {
		case store.ChanSignal:
			_, _ = fmt.Fprintf(stderr, "Enter the code sent by Signal: approval channels verify %s <code>\n", out.Channel.ID)
		case store.ChanEmail:
			_, _ = fmt.Fprintln(stderr, "Open the link in the email to confirm the address.")
		case store.ChanWebhook:
			_, _ = fmt.Fprintln(stderr, "The webhook verifies by echoing the challenge it receives.")
		}
	}
	return nil
}

// ChannelsVerifyCmd submits a verification code.
type ChannelsVerifyCmd struct {
	APIFlags
	ID   string `arg:""`
	Code string `arg:""`
}

// Run implements channels verify.
func (c *ChannelsVerifyCmd) Run(ctx context.Context) error {
	return c.client().Do(ctx, "POST", "/me/channels/"+url.PathEscape(c.ID)+"/verify", map[string]string{"code": c.Code}, nil)
}

// ChannelsIDCmd is a channel verb taking only an id.
type ChannelsIDCmd struct {
	APIFlags
	ID string `arg:""`
}

func (c *ChannelsIDCmd) path() string { return "/me/channels/" + url.PathEscape(c.ID) }

// ChannelsResendCmd sends a new verification code.
type ChannelsResendCmd struct{ ChannelsIDCmd }

// Run implements channels resend.
func (c *ChannelsResendCmd) Run(ctx context.Context) error {
	return c.client().Do(ctx, "POST", c.path()+"/resend", nil, nil)
}

// ChannelsTestCmd sends a test notification.
type ChannelsTestCmd struct{ ChannelsIDCmd }

// Run implements channels test.
func (c *ChannelsTestCmd) Run(ctx context.Context) error {
	return c.client().Do(ctx, "POST", c.path()+"/test", nil, nil)
}

// ChannelsRmCmd removes a channel.
type ChannelsRmCmd struct{ ChannelsIDCmd }

// Run implements channels rm.
func (c *ChannelsRmCmd) Run(ctx context.Context) error {
	return c.client().Do(ctx, "DELETE", c.path(), nil, nil)
}

// CallbacksCmd shows or sets a client's callback allowlist (owner).
type CallbacksCmd struct {
	APIFlags
	Client string   `arg:"" help:"Client name"`
	Allow  []string `help:"https URL prefixes callbacks may go to (replaces the list)"`
	Rotate bool     `help:"Issue a new signing secret"`
}

// Run implements callbacks.
func (c *CallbacksCmd) Run(ctx context.Context) error {
	p := "/clients/" + url.PathEscape(c.Client) + "/callbacks"
	var out store.CallbackConfig
	if c.Allow == nil && !c.Rotate {
		if err := c.client().Do(ctx, "GET", p, nil, &out); err != nil {
			return err
		}
	} else {
		allow := c.Allow
		if allow == nil {
			var cur store.CallbackConfig
			if err := c.client().Do(ctx, "GET", p, nil, &cur); err != nil {
				return err
			}
			allow = cur.Allow
		}
		if err := c.client().Do(ctx, "PUT", p, map[string]any{"allow": allow, "rotate": c.Rotate}, &out); err != nil {
			return err
		}
	}
	for _, a := range out.Allow {
		_, _ = fmt.Fprintln(stdout, a)
	}
	if out.Secret != "" {
		_, _ = fmt.Fprintf(stderr, "Callback signing secret (shown once): %s\n", out.Secret)
	}
	return nil
}

package program

import (
	"context"
	"fmt"

	"github.com/alecthomas/kong"

	"github.com/deweysasser/authority-service/internal/store"
)

// AdminCmd groups offline administration commands. They open the database
// directly, so run them where the server's data directory is (in the
// container, with docker exec).
type AdminCmd struct {
	Data string `default:"./data" env:"APPROVAL_DATA" help:"Data directory"`

	CreateHuman  CreateHumanCmd  `cmd:"" help:"Create an active human (until OIDC sign-in exists)"`
	CreateAgent  CreateAgentCmd  `cmd:"" help:"Create an active agent operated by a human"`
	CreateClient CreateClientCmd `cmd:"" help:"Create an asking client owned by a human; prints its token once"`
	AcceptClient AcceptClientCmd `cmd:"" help:"Let a client ask a human"`
	IssueToken   IssueTokenCmd   `cmd:"" help:"Mint an API token for a human or agent; prints it once"`
	ListActors   ListActorsCmd   `cmd:"" help:"List actors"`
	SetActor     SetActorCmd     `cmd:"" help:"Approve, reject, suspend or resume an actor"`
	Grant        GrantRoleCmd    `cmd:"" help:"Grant a role (admin, actor_admin, view_all) to a human"`
	Revoke       RevokeRoleCmd   `cmd:"" help:"Revoke a role"`
}

func withStore(ctx context.Context, admin *AdminCmd, fn func(*store.Store) error) error {
	st, err := openStore(ctx, admin.Data)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	return fn(st)
}

// CreateHumanCmd creates a human.
type CreateHumanCmd struct {
	Name  string `required:"" help:"Unique name"`
	Email string `help:"Email address"`
}

// Run implements the command.
func (c *CreateHumanCmd) Run(ctx context.Context, admin *AdminCmd) error {
	return withStore(ctx, admin, func(st *store.Store) error {
		a, err := st.CreateHuman(ctx, store.AdminCLI, c.Name, c.Email)
		if err == nil {
			fmt.Fprintf(stdout, "created human %s (%s)\n", a.Name, a.ID)
		}
		return err
	})
}

// CreateAgentCmd creates an agent.
type CreateAgentCmd struct {
	Name     string `required:"" help:"Unique name"`
	Operator string `required:"" help:"Name of the human who operates it"`
}

// Run implements the command.
func (c *CreateAgentCmd) Run(ctx context.Context, admin *AdminCmd) error {
	return withStore(ctx, admin, func(st *store.Store) error {
		a, err := st.CreateAgent(ctx, store.AdminCLI, c.Name, c.Operator)
		if err == nil {
			fmt.Fprintf(stdout, "created agent %s (%s)\n", a.Name, a.ID)
		}
		return err
	})
}

// CreateClientCmd creates a client.
type CreateClientCmd struct {
	Owner string `required:"" help:"Name of the owning human"`
	Name  string `required:"" help:"Unique client name"`
}

// Run implements the command.
func (c *CreateClientCmd) Run(ctx context.Context, admin *AdminCmd) error {
	return withStore(ctx, admin, func(st *store.Store) error {
		cl, tok, err := st.CreateClient(ctx, store.AdminCLI, c.Owner, c.Name)
		if err == nil {
			fmt.Fprintf(stdout, "created client %s (%s)\ntoken %s\n", cl.Name, cl.ID, tok)
		}
		return err
	})
}

// AcceptClientCmd records that a human accepts requests from a client.
type AcceptClientCmd struct {
	Human  string `required:"" help:"Human name"`
	Client string `required:"" help:"Client name"`
}

// Run implements the command.
func (c *AcceptClientCmd) Run(ctx context.Context, admin *AdminCmd) error {
	return withStore(ctx, admin, func(st *store.Store) error {
		err := st.AcceptClient(ctx, store.AdminCLI, c.Human, c.Client)
		if err == nil {
			fmt.Fprintf(stdout, "%s accepts requests from %s\n", c.Human, c.Client)
		}
		return err
	})
}

// IssueTokenCmd mints a token.
type IssueTokenCmd struct {
	Actor string `required:"" help:"Human or agent name"`
}

// Run implements the command.
func (c *IssueTokenCmd) Run(ctx context.Context, admin *AdminCmd) error {
	return withStore(ctx, admin, func(st *store.Store) error {
		tok, err := st.IssueToken(ctx, store.AdminCLI, c.Actor)
		if err == nil {
			fmt.Fprintf(stdout, "token %s\n", tok)
		}
		return err
	})
}

// AfterApply makes the admin flags available to subcommands' Run.
func (a *AdminCmd) AfterApply(kctx *kong.Context) error {
	kctx.Bind(a)
	return nil
}

// ListActorsCmd lists actors, all pages.
type ListActorsCmd struct {
	State string `help:"Only actors in this state (pending, active, suspended, rejected)"`
}

// Run implements the command.
func (c *ListActorsCmd) Run(ctx context.Context, admin *AdminCmd) error {
	return withStore(ctx, admin, func(st *store.Store) error {
		after := ""
		for {
			as, err := st.ListActors(ctx, c.State, after, 500)
			if err != nil {
				return err
			}
			for _, a := range as {
				_, _ = fmt.Fprintf(stdout, "%s  %-6s %-10s %s %v\n", a.ID, a.Kind, a.State, a.Name, a.Roles)
			}
			if len(as) < 500 {
				return nil
			}
			after = as[len(as)-1].Name
		}
	})
}

// SetActorCmd applies a lifecycle verb.
type SetActorCmd struct {
	Name string `required:"" help:"Actor name"`
	Verb string `required:"" enum:"approve,reject,suspend,resume" help:"approve, reject, suspend or resume"`
}

// Run implements the command.
func (c *SetActorCmd) Run(ctx context.Context, admin *AdminCmd) error {
	return withStore(ctx, admin, func(st *store.Store) error {
		a, err := st.ActorByName(ctx, c.Name)
		if err != nil {
			return err
		}
		a, err = st.SetActorState(ctx, store.AdminCLI, a.ID, c.Verb)
		if err == nil {
			_, _ = fmt.Fprintf(stdout, "%s is %s\n", a.Name, a.State)
		}
		return err
	})
}

// GrantRoleCmd grants a role.
type GrantRoleCmd struct {
	Name string `required:"" help:"Human name"`
	Role string `required:"" enum:"admin,actor_admin,view_all"`
}

// Run implements the command.
func (c *GrantRoleCmd) Run(ctx context.Context, admin *AdminCmd) error {
	return withStore(ctx, admin, func(st *store.Store) error {
		a, err := st.ActorByName(ctx, c.Name)
		if err != nil {
			return err
		}
		return st.GrantRole(ctx, store.AdminCLI, a.ID, c.Role)
	})
}

// RevokeRoleCmd revokes a role.
type RevokeRoleCmd struct {
	Name string `required:"" help:"Human name"`
	Role string `required:"" enum:"admin,actor_admin,view_all"`
}

// Run implements the command.
func (c *RevokeRoleCmd) Run(ctx context.Context, admin *AdminCmd) error {
	return withStore(ctx, admin, func(st *store.Store) error {
		a, err := st.ActorByName(ctx, c.Name)
		if err != nil {
			return err
		}
		return st.RevokeRole(ctx, store.AdminCLI, a.ID, c.Role)
	})
}

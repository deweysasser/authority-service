package program

import (
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/alecthomas/kong"
	"github.com/mattn/go-colorable"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

var exitFunc = os.Exit

// Options is the structure of program options
type Options struct {
	Version kong.VersionFlag `help:"Show program version"`

	Debug        bool   `group:"Info" help:"Show debugging information"`
	OutputFormat string `group:"Info" enum:"auto,jsonl,terminal" default:"auto" help:"How to show program output (auto|terminal|jsonl)"`
	Quiet        bool   `group:"Info" help:"Be less verbose than usual"`

	Server ServerCmd `cmd:"" help:"Run the approval server"`
	Admin  AdminCmd  `cmd:"" help:"Offline administration (opens the database directly)"`

	Login    LoginCmd    `cmd:"" help:"Sign the CLI in through the browser"`
	Open     OpenCmd     `cmd:"" help:"Open a request's approval page"`
	Ask      AskCmd      `cmd:"" help:"Ask for approval (client token)"`
	Status   StatusCmd   `cmd:"" help:"Show a request"`
	Watch    WatchCmd    `cmd:"" help:"Print each result revision of a request until it ends"`
	Withdraw WithdrawCmd `cmd:"" help:"Withdraw a pending request (client token)"`
	Close    CloseCmd    `cmd:"" help:"Close a resolved request (client token)"`
	Inbox    InboxCmd    `cmd:"" help:"List requests waiting on my vote"`
	Vote     VoteCmd     `cmd:"" help:"Approve or reject a request"`
	End      EndCmd      `cmd:"" help:"End my time-limited approval now"`

	Delegate    DelegateCmd    `cmd:"" help:"Delegate my seat on a request, or on a standing request"`
	Escalate    EscalateCmd    `cmd:"" help:"Hand a delegated seat back up the chain"`
	Delegations DelegationsCmd `cmd:"" help:"List or revoke delegations"`
	Standing    StandingCmd    `cmd:"" help:"Manage standing requests"`
	Channels    ChannelsCmd    `cmd:"" help:"Manage my notification channels"`
	Callbacks   CallbacksCmd   `cmd:"" help:"Show or set a client's callback allowlist (client owner)"`

	Request    RequestCmd    `cmd:"" help:"Request access for myself on a workflow-backed standing request"`
	Done       DoneCmd       `cmd:"" help:"Relinquish my access now"`
	RetryGrant RetryGrantCmd `cmd:"" name:"retry-grant" help:"Retry a failed grant"`
	Executor   ExecutorCmd   `cmd:"" help:"Run, register or test an executor"`
	Executors  ExecutorsCmd  `cmd:"" help:"List and approve executors (admin)"`
	Workflows  WorkflowsCmd  `cmd:"" help:"List or define workflow instances"`

	AuthorizedKeys AuthorizedKeysCmd `cmd:"" name:"authorized-keys" help:"sshd AuthorizedKeysCommand helper for ssh-authorized-keys in command mode"`
}

// Parse calls the CLI parsing routines
func (program *Options) Parse(args []string) (*kong.Context, error) {
	parser, err := kong.New(program,
		kong.ShortUsageOnError(),
		kong.Vars{"version": Version},
		kong.Exit(func(code int) { exitFunc(code) }),
		kong.Description("Approval service: ask humans (or their delegates) for scoped, time-limited approval."),
	)

	if err != nil {
		fmt.Println(err)
		return nil, err
	}

	return parser.Parse(args)
}

// AfterApply runs after the options are parsed but before anything runs
func (program *Options) AfterApply() error {
	program.initLogging()
	return nil
}

func (program *Options) initLogging() {
	switch {
	case program.Debug:
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	case program.Quiet:
		zerolog.SetGlobalLevel(zerolog.WarnLevel)
	default:
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	}

	// Logs go to stderr so command output on stdout stays clean for scripts.
	var out io.Writer = os.Stderr

	if os.Getenv("TERM") == "" && runtime.GOOS == "windows" {
		out = colorable.NewColorableStderr()
	}

	if program.OutputFormat == "terminal" ||
		(program.OutputFormat == "auto" && isTerminal(os.Stderr)) {
		log.Logger = log.Output(zerolog.ConsoleWriter{Out: out})
	} else {
		log.Logger = log.Output(out)
	}

	log.Logger.Debug().
		Str("version", Version).
		Str("program", os.Args[0]).
		Msg("Starting")
}

// isTerminal returns true if the file given points to a character device (i.e. a terminal)
func isTerminal(file *os.File) bool {
	if fileInfo, err := file.Stat(); err != nil {
		log.Err(err).Msg("Error running stat")
		return false
	} else {
		return (fileInfo.Mode() & os.ModeCharDevice) != 0
	}
}

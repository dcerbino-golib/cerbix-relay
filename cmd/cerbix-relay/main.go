// Command cerbix-relay is the selective SSDP and Wake-on-LAN relay executable.
//
// It parses the command line, loads and statically checks the JSON
// configuration, and runs internal/relay until SIGINT or SIGTERM. It does not
// daemonize, write PID files, restart itself or reload configuration.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/nftguard"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/preflight"
	"github.com/dcerbino-golib/cerbix-relay/internal/relay"
	"github.com/dcerbino-golib/cerbix-relay/internal/transport"
)

// Exit codes.
const (
	exitOK      = 0 // help, version, valid check or orderly shutdown
	exitFailure = 1 // operational startup or runtime failure, Coordinator fault
	exitUsage   = 2 // invalid arguments or configuration
)

// env holds the process collaborators so the CLI is testable without os.Exit.
type env struct {
	stdout, stderr io.Writer
	open           func(string) (io.ReadCloser, error)
	run            func(context.Context, config.Config, *slog.Logger) error
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli(ctx, os.Args[1:], env{
		stdout: os.Stdout, stderr: os.Stderr,
		open: func(p string) (io.ReadCloser, error) { return os.Open(p) },
		run:  relay.Run,
	})
	stop()
	os.Exit(code)
}

const usage = `Usage:
  cerbix-relay --config FILE                 run the relay until SIGINT/SIGTERM
  cerbix-relay --check-config --config FILE  validate FILE statically and exit
  cerbix-relay --print-nftables --config FILE
                                             print the external nftables guard
                                             derived from FILE and exit
  cerbix-relay --version                     print version information
  cerbix-relay --help                        print this help

Exit codes: 0 success or orderly shutdown, 1 operational failure,
2 invalid arguments or configuration.

--check-config does not open sockets and does not verify interface
availability, kernel privileges or network interoperability.
`

func cli(ctx context.Context, args []string, e env) int {
	fl := flag.NewFlagSet("cerbix-relay", flag.ContinueOnError)
	fl.SetOutput(io.Discard) // diagnostics below never echo argument values
	path := fl.String("config", "", "configuration file")
	check := fl.Bool("check-config", false, "validate the configuration and exit")
	printNft := fl.Bool("print-nftables", false, "print the nftables guard for the configuration and exit")
	version := fl.Bool("version", false, "print version information")
	err := fl.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(e.stdout, usage)
		return exitOK
	case err != nil:
		return usageError(e, "invalid arguments")
	case fl.NArg() > 0:
		return usageError(e, "unexpected positional arguments")
	}
	set := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if *version {
		if set["config"] || set["check-config"] || set["print-nftables"] {
			return usageError(e, "--version cannot be combined with other options")
		}
		fmt.Fprintln(e.stdout, versionString())
		return exitOK
	}
	if *check && *printNft {
		return usageError(e, "--check-config cannot be combined with --print-nftables")
	}
	if *path == "" {
		return usageError(e, "--config FILE is required")
	}
	cfg, err := load(e, *path)
	if err != nil {
		fmt.Fprintln(e.stderr, "cerbix-relay: configuration rejected:", err)
		return exitUsage
	}
	caps, err := checkConfig(cfg)
	if err != nil {
		fmt.Fprintln(e.stderr, "cerbix-relay: configuration rejected:", err)
		return exitUsage
	}
	if *printNft {
		rules, err := nftguard.Ruleset(cfg)
		if errors.Is(err, transport.ErrConfig) {
			fmt.Fprintln(e.stderr, "cerbix-relay: configuration is inert: no guard to generate")
			return exitUsage
		}
		if err != nil {
			fmt.Fprintln(e.stderr, "cerbix-relay: configuration rejected:", safe(err))
			return exitUsage
		}
		fmt.Fprint(e.stdout, rules)
		return exitOK
	}
	if *check {
		state := "active"
		if caps == (transport.Capabilities{}) {
			state = "inert"
		}
		fmt.Fprintf(e.stdout, "configuration valid (%s): search=%t notify=%t wake=%t\n", state, caps.Search, caps.Notify, caps.Wake)
		fmt.Fprintln(e.stdout, "static check only: interface availability, kernel privileges and network interoperability are not verified")
		return exitOK
	}
	log := slog.New(slog.NewTextHandler(e.stderr, &slog.HandlerOptions{Level: level(cfg.LoggingLevel)}))
	log.Info("cerbix-relay starting", "version", versionString())
	if err = e.run(ctx, cfg, log); err != nil {
		log.Error("cerbix-relay failed", "error", err.Error())
		return exitFailure
	}
	return exitOK
}

func usageError(e env, msg string) int {
	fmt.Fprintf(e.stderr, "cerbix-relay: %s\n\n%s", msg, usage)
	return exitUsage
}

// load reads and decodes one configuration file and always closes it. The
// errors name only a closed reason, never the path or file content.
func load(e env, path string) (config.Config, error) {
	f, err := e.open(path)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return config.Config{}, errors.New("file not found")
		case errors.Is(err, fs.ErrPermission):
			return config.Config{}, errors.New("file not readable")
		}
		return config.Config{}, errors.New("file cannot be opened")
	}
	cfg, err := config.Decode(f)
	if cerr := f.Close(); err == nil && cerr != nil {
		return config.Config{}, errors.New("file cannot be closed")
	}
	if err != nil {
		return config.Config{}, safe(err)
	}
	return cfg, nil
}

// checkConfig applies the same static contracts relay.Run applies before
// opening anything: Validate, the preflight gate, policy compilation and the
// pure socket topology. It opens no socket and needs no privileges.
func checkConfig(cfg config.Config) (transport.Capabilities, error) {
	if err := config.Validate(cfg); err != nil {
		return transport.Capabilities{}, safe(err)
	}
	a, err := preflight.Analyze(cfg)
	if err != nil {
		return transport.Capabilities{}, safe(err)
	}
	if !a.PassesGate() {
		return transport.Capabilities{}, preflightError(a)
	}
	if _, err = policy.Compile(cfg); err != nil {
		return transport.Capabilities{}, safe(err)
	}
	_, caps, err := transport.Topology(cfg)
	if err != nil && !(errors.Is(err, transport.ErrConfig) && caps == (transport.Capabilities{})) {
		return transport.Capabilities{}, safe(err)
	}
	return caps, nil
}

// maxIssues bounds the preflight issues printed for one rejection.
const maxIssues = 5

func preflightError(a preflight.Assessment) error {
	names := [...]string{"invalid", "inert", "feasible", "partial", "impossible"}
	st := "unknown"
	if int(a.State()) < len(names) {
		st = names[a.State()]
	}
	msg := "preflight gate failed (" + st + ")"
	issues := a.Issues()
	for i, is := range issues {
		if i == maxIssues {
			msg += fmt.Sprintf("; %d more", len(issues)-maxIssues)
			break
		}
		msg += fmt.Sprintf("; %s at %s", is.Code, is.Path)
	}
	return errors.New(msg)
}

// safe keeps only diagnostics whose text is a closed code plus a schema path
// (config, preflight and policy errors never include input values).
func safe(err error) error {
	var ce *config.Error
	var pe preflight.Error
	var po policy.Error
	switch {
	case errors.As(err, &ce), errors.As(err, &pe), errors.As(err, &po):
		return err
	}
	return errors.New("invalid configuration")
}

func level(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}

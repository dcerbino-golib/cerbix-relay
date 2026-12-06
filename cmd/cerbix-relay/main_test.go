package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/relay"
)

type result struct {
	code           int
	stdout, stderr string
	ran            bool
}

func run(t *testing.T, ctx context.Context, rn func(context.Context, config.Config, *slog.Logger) error, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	var r result
	e := env{stdout: &out, stderr: &errb,
		open: func(p string) (io.ReadCloser, error) { return os.Open(p) },
		run: func(ctx context.Context, c config.Config, l *slog.Logger) error {
			r.ran = true
			if rn == nil {
				t.Error("relay started unexpectedly")
				return nil
			}
			return rn(ctx, c, l)
		}}
	r.code = cli(ctx, args, e)
	r.stdout, r.stderr = out.String(), errb.String()
	return r
}

func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func example(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../configs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const inert = `{"schema_version": 1}`

func TestHelpAndVersionWithoutConfig(t *testing.T) {
	for _, a := range [][]string{{"--help"}, {"-h"}, {"-help"}} {
		r := run(t, context.Background(), nil, a...)
		if r.code != exitOK || !strings.Contains(r.stdout, "--check-config") || r.stderr != "" {
			t.Fatal(a, r)
		}
	}
	r := run(t, context.Background(), nil, "--version")
	if r.code != exitOK || !strings.HasPrefix(r.stdout, "cerbix-relay ") || !strings.Contains(r.stdout, goruntime.Version()) {
		t.Fatal(r)
	}
}

func TestVersionFormat(t *testing.T) {
	for _, c := range []struct {
		inj  string
		b    buildFacts
		want string
	}{
		{"", buildFacts{}, "cerbix-relay dev "},
		{"", buildFacts{module: "(devel)"}, "cerbix-relay dev "},
		{"", buildFacts{module: "v0.0.0-20261206085506-5558438a7028+dirty"}, "cerbix-relay dev "},
		{"", buildFacts{module: "v1.2.3"}, "cerbix-relay v1.2.3 "},
		{"v9.9.9-test", buildFacts{module: "v0.0.0-x"}, "cerbix-relay v9.9.9-test "},
		{"", buildFacts{revision: "0123456789abcdef", modified: true}, "cerbix-relay dev revision 0123456789ab-dirty "},
	} {
		if got := format(c.inj, c.b); !strings.HasPrefix(got, c.want) {
			t.Fatalf("%+v: %q", c, got)
		}
	}
}

func TestArgumentErrors(t *testing.T) {
	p := write(t, inert)
	for _, a := range [][]string{
		{},                              // missing --config
		{"--check-config"},              // missing --config
		{"--config", ""},                // empty path
		{"--unknown"},                   // unknown flag
		{"--config", p, "extra"},        // positional argument
		{"--version", "--config", p},    // conflicting modes
		{"--version", "--check-config"}, // conflicting modes
		{"--check-config=maybe"},        // malformed boolean
		{"--config"},                    // missing value
		{"--version", "secret-positional"},
	} {
		r := run(t, context.Background(), nil, a...)
		if r.code != exitUsage || r.ran || !strings.Contains(r.stderr, "Usage:") || r.stdout != "" {
			t.Fatal(a, r)
		}
		if strings.Contains(r.stderr, "secret-positional") || strings.Contains(r.stderr, "maybe") {
			t.Fatal("argument echoed", r.stderr)
		}
	}
}

func TestConfigurationErrors(t *testing.T) {
	dir := t.TempDir()
	unreadable := write(t, inert)
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Fatal(err)
	}
	semantic := strings.Replace(example(t), `"query_port": 41900`, `"query_port": 1900`, 1)
	privateID := strings.Replace(example(t), `"screen-example"`, `"household tv!"`, 1)
	unknownKey := `{"schema_version": 1, "household-198.51.100.77": 1}`
	impossible := strings.Replace(example(t), `"logging"`, `"limits": {"ssdp_datagram_bytes": 64, "ssdp_line_bytes": 64}, "logging"`, 1)
	cases := map[string]string{
		"missing":    filepath.Join(dir, "absent.json"),
		"directory":  dir,
		"malformed":  write(t, `{"schema_version": 1`),
		"trailing":   write(t, inert+" {}"),
		"semantic":   write(t, semantic),
		"private-id": write(t, privateID),
		"unknown":    write(t, unknownKey),
		"preflight":  write(t, impossible),
	}
	if os.Geteuid() != 0 { // root can read a mode-0 file
		cases["unreadable"] = unreadable
	}
	for name, p := range cases {
		for _, mode := range [][]string{{"--check-config", "--config", p}, {"--config", p}} {
			r := run(t, context.Background(), nil, mode...)
			if r.code != exitUsage || r.ran || !strings.Contains(r.stderr, "configuration rejected") {
				t.Fatal(name, mode, r)
			}
			for _, leak := range []string{"household", "198.51.100", "screen-example", p} {
				if strings.Contains(r.stderr, leak) {
					t.Fatal(name, "diagnostic leaked", leak, r.stderr)
				}
			}
		}
	}
}

func TestCheckConfigValidActiveAndInert(t *testing.T) {
	for name, c := range map[string]struct{ content, want string }{
		"active": {example(t), "configuration valid (active): search=true notify=true wake=true"},
		"inert":  {inert, "configuration valid (inert): search=false notify=false wake=false"},
	} {
		// run == nil: any attempt to start the relay (and open sockets) fails the test.
		r := run(t, context.Background(), nil, "--check-config", "--config", write(t, c.content))
		if r.code != exitOK || r.ran || !strings.Contains(r.stdout, c.want) || !strings.Contains(r.stdout, "not verified") || r.stderr != "" {
			t.Fatal(name, r)
		}
	}
}

func TestRunExitCodes(t *testing.T) {
	p := write(t, example(t))
	for _, c := range []struct {
		err  error
		code int
	}{{nil, exitOK}, {relay.ErrFault, exitFailure}, {relay.ErrClock, exitFailure}, {errors.New("open transport: bind"), exitFailure}} {
		r := run(t, context.Background(), func(context.Context, config.Config, *slog.Logger) error { return c.err }, "--config", p)
		if r.code != c.code || !r.ran {
			t.Fatal(c.err, r)
		}
		if c.err != nil && !strings.Contains(r.stderr, "cerbix-relay failed") {
			t.Fatal(r.stderr)
		}
	}
}

func TestRunCancellation(t *testing.T) {
	p := write(t, inert)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(10 * time.Millisecond); cancel() }()
	r := run(t, ctx, func(ctx context.Context, _ config.Config, _ *slog.Logger) error { <-ctx.Done(); return nil }, "--config", p)
	if r.code != exitOK || !strings.Contains(r.stderr, "cerbix-relay starting") {
		t.Fatal(r)
	}
	// A failure reported during cancellation is not masked as success.
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	r = run(t, ctx2, func(ctx context.Context, _ config.Config, _ *slog.Logger) error { <-ctx.Done(); return relay.ErrFault }, "--config", p)
	if r.code != exitFailure {
		t.Fatal(r)
	}
}

func TestLogLevelFromConfiguration(t *testing.T) {
	quiet := strings.Replace(example(t), `"level": "info"`, `"level": "error"`, 1)
	r := run(t, context.Background(), func(_ context.Context, _ config.Config, l *slog.Logger) error {
		l.Info("should be filtered")
		return nil
	}, "--config", write(t, quiet))
	if r.code != exitOK || strings.Contains(r.stderr, "should be filtered") || strings.Contains(r.stderr, "starting") {
		t.Fatal(r)
	}
}

// With the real relay.Run, active execution on a non-Linux platform fails
// explicitly (transport.ErrUnsupported) without opening sockets.
func TestUnsupportedPlatform(t *testing.T) {
	if goruntime.GOOS == "linux" {
		t.Skip("Linux supports active execution")
	}
	var out, errb bytes.Buffer
	code := cli(context.Background(), []string{"--config", write(t, example(t))}, env{stdout: &out, stderr: &errb,
		open: func(p string) (io.ReadCloser, error) { return os.Open(p) }, run: relay.Run})
	if code != exitFailure || !strings.Contains(errb.String(), "only on Linux") {
		t.Fatal(code, errb.String())
	}
}

type closeSpy struct {
	io.Reader
	closed *bool
}

func (c closeSpy) Close() error { *c.closed = true; return nil }

func TestConfigFileClosed(t *testing.T) {
	for _, content := range []string{inert, "{"} {
		closed := false
		var errb bytes.Buffer
		cli(context.Background(), []string{"--check-config", "--config", "x"}, env{stdout: io.Discard, stderr: &errb,
			open: func(string) (io.ReadCloser, error) { return closeSpy{strings.NewReader(content), &closed}, nil }})
		if !closed {
			t.Fatal("configuration file not closed", content)
		}
	}
}

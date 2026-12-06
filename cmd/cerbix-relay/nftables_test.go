package main

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestPrintNftables(t *testing.T) {
	p := write(t, example(t))
	r := run(t, context.Background(), nil, "--print-nftables", "--config", p)
	want, err := os.ReadFile("../../deploy/nftables/cerbix-relay.nft")
	if err != nil {
		t.Fatal(err)
	}
	if r.code != exitOK || r.ran || r.stderr != "" || r.stdout != string(want) {
		t.Fatalf("%d %q", r.code, r.stderr)
	}
	for _, a := range [][]string{
		{"--print-nftables"},
		{"--print-nftables", "--check-config", "--config", p},
		{"--version", "--print-nftables"},
	} {
		if r := run(t, context.Background(), nil, a...); r.code != exitUsage || r.ran || r.stdout != "" || !strings.Contains(r.stderr, "Usage:") {
			t.Fatal(a, r)
		}
	}
	if r := run(t, context.Background(), nil, "--print-nftables", "--config", write(t, inert)); r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "inert") {
		t.Fatal(r)
	}
	if r := run(t, context.Background(), nil, "--print-nftables", "--config", write(t, "{}")); r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "configuration rejected") {
		t.Fatal(r)
	}
}

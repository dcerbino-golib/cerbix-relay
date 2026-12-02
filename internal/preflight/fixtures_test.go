package preflight

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"net/netip"
	"os"
	"slices"
	"testing"
)

func minimal(t testing.TB) config.Config {
	t.Helper()
	c, e := config.Decode(bytes.NewBufferString(`{"schema_version":1}`))
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func example(t testing.TB) config.Config {
	t.Helper()
	b, e := os.ReadFile("../../configs/example.json")
	if e != nil {
		t.Fatal(e)
	}
	c, e := config.Decode(bytes.NewReader(b))
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func copyConfig(c config.Config) config.Config {
	if c.Interfaces != nil {
		v := *c.Interfaces
		c.Interfaces = &v
	}
	c.ClientSources = slices.Clone(c.ClientSources)
	c.Devices = slices.Clone(c.Devices)
	for i := range c.Devices {
		d := &c.Devices[i]
		if d.WoL != nil {
			v := *d.WoL
			d.WoL = &v
		}
		if d.SSDP != nil {
			v := *d.SSDP
			v.ST = slices.Clone(v.ST)
			v.NT = slices.Clone(v.NT)
			v.NTS = slices.Clone(v.NTS)
			if v.Location != nil {
				l := *v.Location
				l.Hosts = slices.Clone(l.Hosts)
				l.Schemes = slices.Clone(l.Schemes)
				l.Ports = slices.Clone(l.Ports)
				v.Location = &l
			}
			d.SSDP = &v
		}
	}
	return c
}
func searchConfig(t testing.TB, lists ...[]string) config.Config {
	t.Helper()
	c := example(t)
	c.WoL.Enabled = false
	c.Devices = nil
	for i, st := range lists {
		d := copyConfig(example(t)).Devices[0]
		d.ID = fmt.Sprintf("synthetic-%d", i)
		d.Address = netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 10+i))
		d.WoL = nil
		d.SSDP.Profile = config.Strict
		d.SSDP.ST = slices.Clone(st)
		d.SSDP.NT = nil
		d.SSDP.NTS = nil
		d.SSDP.Location.Hosts = []netip.Addr{d.Address}
		c.Devices = append(c.Devices, d)
	}
	return c
}

// Independently assembled wire schema, documentary IPs and locally administered
// synthetic MACs. No dependency on private captures or temporary directories.
func maximumJSON(t testing.TB) []byte {
	t.Helper()
	b, e := os.ReadFile("../../configs/example.json")
	if e != nil {
		t.Fatal(e)
	}
	var root map[string]any
	if e = json.Unmarshal(b, &root); e != nil {
		t.Fatal(e)
	}
	targets := make([]string, 16)
	for i := range targets {
		targets[i] = fmt.Sprintf("urn:a:device:%c:1", 'A'+i)
	}
	devs := make([]any, 64)
	for i := range devs {
		ip := fmt.Sprintf("198.51.100.%d", 10+i)
		ports := []int{80, 443}
		for p := 1; p <= 14; p++ {
			ports = append(ports, p)
		}
		devs[i] = map[string]any{"id": fmt.Sprintf("d%d", i), "address": ip, "ssdp": map[string]any{"profile": "strict", "st": targets, "nt": targets, "nts": []string{"ssdp:alive", "ssdp:byebye", "ssdp:update"}, "location": map[string]any{"hosts": []string{ip}, "schemes": []string{"http", "https"}, "ports": ports}}, "wol": map[string]any{"mac": fmt.Sprintf("02:00:00:00:01:%02x", i)}}
	}
	root["devices"] = devs
	out, e := json.Marshal(root)
	if e != nil || len(out) > 65536 {
		t.Fatal("maximum fixture", e, len(out))
	}
	return out
}
func maximum(t testing.TB) config.Config {
	t.Helper()
	c, e := config.Decode(bytes.NewReader(maximumJSON(t)))
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func mustAnalyze(t testing.TB, c config.Config) Assessment {
	t.Helper()
	a, e := Analyze(c)
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func errorCount(a Assessment) int {
	n := 0
	for _, i := range a.Issues() {
		if i.Severity == Failure {
			n++
		}
	}
	return n
}
func copyAssessment(a Assessment) Assessment {
	a.caps = slices.Clone(a.caps)
	a.rows = slices.Clone(a.rows)
	a.devices = slices.Clone(a.devices)
	a.endpoints = slices.Clone(a.endpoints)
	a.scopes = slices.Clone(a.scopes)
	a.issues = slices.Clone(a.issues)
	return a
}

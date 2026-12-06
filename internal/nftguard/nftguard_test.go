package nftguard

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/transport"
)

func example(t *testing.T) config.Config {
	t.Helper()
	f, err := os.Open("../../configs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cfg, err := config.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// TestExampleGolden keeps deploy/nftables/cerbix-relay.nft identical to the
// generator output for configs/example.json.
func TestExampleGolden(t *testing.T) {
	got, err := Ruleset(example(t))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../deploy/nftables/cerbix-relay.nft")
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("deploy/nftables/cerbix-relay.nft is stale; regenerate with --print-nftables:\n%s", got)
	}
}

func rules(t *testing.T, cfg config.Config) string {
	t.Helper()
	r, err := Ruleset(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRulesetShape(t *testing.T) {
	r := rules(t, example(t))
	for _, line := range strings.Split(r, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		for _, banned := range []string{"flush", "policy drop", "ip_forward", "table ip ", "table inet filter", "destroy"} {
			if strings.Contains(line, banned) {
				t.Fatal("must not contain", banned, line)
			}
		}
		if strings.HasPrefix(line, "delete") && line != "delete table "+Table {
			t.Fatal("deletes something else", line)
		}
	}
	// Atomic replacement idiom: create (idempotent), delete, recreate, in one file.
	if !strings.Contains(r, "table inet cerbix_relay\ndelete table inet cerbix_relay\n\ntable inet cerbix_relay {") {
		t.Fatal("replacement idiom")
	}
	for _, want := range []string{
		"hook input priority filter - 10; policy accept;",
		"hook forward priority filter - 10; policy accept;",
		"hook output priority filter - 10; policy accept;",
		`iifname { "client0", "device0" } counter drop`,
		`oifname { "client0", "device0" } counter drop`,
		ReadyPrefix + "client0 192.0.2.2/24 up",
		ReadyPrefix + "device0 198.51.100.2/24 up",
	} {
		if !strings.Contains(r, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Count(r, "counter drop comment \"everything else\"") != 2 {
		t.Fatal("default drops")
	}
}

func TestRulesetFollowsTopology(t *testing.T) {
	cfg := example(t)
	full := rules(t, cfg)
	if again := rules(t, cfg); again != full {
		t.Fatal("not deterministic")
	}

	ssdpOnly := cfg
	ssdpOnly.WoL.Enabled = false
	ssdpOnly.Devices = append([]config.Device(nil), cfg.Devices...)
	ssdpOnly.Devices[0].WoL = nil
	r := rules(t, ssdpOnly)
	if strings.Contains(r, "Wake-on-LAN") || !strings.Contains(r, "client M-SEARCH") {
		t.Fatal("ssdp-only", r)
	}

	wolOnly := cfg
	wolOnly.SSDP.Enabled = false
	wolOnly.Devices = append([]config.Device(nil), cfg.Devices...)
	wolOnly.Devices[0].SSDP = nil
	r = rules(t, wolOnly)
	if strings.Contains(r, "1900") || !strings.Contains(r, "client Wake-on-LAN") || !strings.Contains(r, "Wake-on-LAN to devices") {
		t.Fatal("wol-only", r)
	}

	// The comment digest identifies the generated rules: any topology change
	// changes it, an unrelated setting does not.
	digest := func(s string) string {
		i := strings.Index(s, CommentPrefix)
		return s[i : i+len(CommentPrefix)+64]
	}
	if digest(r) == digest(full) {
		t.Fatal("digest unchanged for another topology")
	}
	logging := cfg
	logging.LoggingLevel = "debug"
	if digest(rules(t, logging)) != digest(full) {
		t.Fatal("digest depends on non-topology settings")
	}
	port := cfg
	port.SSDP.QueryPort = 41901
	if digest(rules(t, port)) == digest(full) || !strings.Contains(rules(t, port), "udp dport 41901 accept") {
		t.Fatal("query port")
	}
}

func TestRulesetRejects(t *testing.T) {
	inert := example(t)
	inert.SSDP.Enabled, inert.WoL.Enabled = false, false
	if _, err := Ruleset(inert); !errors.Is(err, transport.ErrConfig) {
		t.Fatal(err)
	}
	bad := example(t)
	bad.Interfaces.Client.Name = "bad name"
	if _, err := Ruleset(bad); err == nil {
		t.Fatal("invalid configuration accepted")
	}
}

// variants returns the supported transport topologies: full, SSDP-only,
// WoL-only, notify-only, search-only and mixed multi-device configurations.
func variants(t *testing.T) map[string]config.Config {
	t.Helper()
	base := example(t)
	dev := base.Devices[0]
	ssdp := *dev.SSDP
	withSSDP := func(st, nt, nts []string) *config.DeviceSSDP {
		s := ssdp
		s.ST, s.NT, s.NTS = st, nt, nts
		return &s
	}
	at := func(d config.Device, id, addr string) config.Device {
		d.ID, d.Address = id, netip.MustParseAddr(addr)
		if d.SSDP != nil {
			s := *d.SSDP
			if s.Location != nil {
				l := *s.Location
				l.Hosts = []netip.Addr{d.Address}
				s.Location = &l
			}
			d.SSDP = &s
		}
		if d.WoL != nil {
			w := *d.WoL
			w.MAC[5] = d.Address.As4()[3]
			d.WoL = &w
		}
		return d
	}
	v := map[string]config.Config{"full": base}
	c := base
	c.WoL.Enabled = false
	c.Devices = []config.Device{at(config.Device{SSDP: dev.SSDP}, "a", "198.51.100.10")}
	v["ssdp-only"] = c
	c = base
	c.SSDP.Enabled = false
	c.Devices = []config.Device{at(config.Device{WoL: dev.WoL}, "a", "198.51.100.10")}
	v["wol-only"] = c
	c = base
	c.WoL.Enabled = false
	c.Devices = []config.Device{at(config.Device{SSDP: withSSDP(nil, ssdp.NT, ssdp.NTS)}, "a", "198.51.100.10")}
	v["notify-only"] = c
	c = base
	c.WoL.Enabled = false
	c.Devices = []config.Device{at(config.Device{SSDP: withSSDP(ssdp.ST, nil, nil)}, "a", "198.51.100.10")}
	v["search-only"] = c
	c = base
	c.ClientSources = []netip.Prefix{netip.MustParsePrefix("192.0.2.64/26"), netip.MustParsePrefix("192.0.2.7/32")}
	c.Devices = []config.Device{
		at(config.Device{SSDP: withSSDP(ssdp.ST, nil, nil)}, "search", "198.51.100.11"),
		at(config.Device{SSDP: withSSDP(nil, ssdp.NT, ssdp.NTS)}, "notify", "198.51.100.12"),
		at(config.Device{WoL: dev.WoL}, "wake", "198.51.100.13"),
		at(dev, "all", "198.51.100.14"),
	}
	v["mixed"] = c
	c = v["mixed"]
	c.WoL.Enabled = false // devices keep WoL entries, but Wake is disabled
	v["mixed-wol-disabled"] = c
	return v
}

func ruleLine(t *testing.T, r, comment string) string {
	t.Helper()
	var found string
	for _, l := range strings.Split(r, "\n") {
		if strings.HasSuffix(l, `comment "`+comment+`"`) {
			if found != "" {
				t.Fatal("duplicate rule", comment)
			}
			found = strings.TrimSpace(l)
		}
	}
	return found
}

// TestRulesetCoversTopology: for every supported topology each socket's
// ingress has exactly one input rule and each egress class it carries has
// exactly one output rule, with the socket's exact address and port; nothing
// is emitted for a socket the topology does not open.
func TestRulesetCoversTopology(t *testing.T) {
	for name, cfg := range variants(t) {
		t.Run(name, func(t *testing.T) {
			specs, caps, err := transport.Topology(cfg)
			if err != nil {
				t.Fatal(err)
			}
			wantCaps := map[string]transport.Capabilities{
				"full": {Search: true, Notify: true, Wake: true}, "ssdp-only": {Search: true, Notify: true},
				"wol-only": {Wake: true}, "notify-only": {Notify: true}, "search-only": {Search: true},
				"mixed": {Search: true, Notify: true, Wake: true}, "mixed-wol-disabled": {Search: true, Notify: true},
			}
			if caps != wantCaps[name] {
				t.Fatal("variant does not exercise the intended topology", caps)
			}
			r := rules(t, cfg)
			has := map[transport.SocketRole]bool{}
			for _, s := range specs {
				has[s.Role] = true
			}
			ci, di := cfg.Interfaces.Client, cfg.Interfaces.Device
			var query, notify []string
			for _, d := range cfg.Devices {
				if cfg.SSDP.Enabled && d.SSDP != nil && len(d.SSDP.ST) > 0 {
					query = append(query, d.Address.String())
				}
				if cfg.SSDP.Enabled && d.SSDP != nil && len(d.SSDP.NT) > 0 && len(d.SSDP.NTS) > 0 {
					notify = append(notify, d.Address.String())
				}
			}
			src := prefixes(cfg.ClientSources)
			want := map[string]struct {
				on   bool
				rule string
			}{
				"client M-SEARCH":        {has[transport.ClientSSDP] && caps.Search, fmt.Sprintf(`iifname "%s" ip saddr %s ip daddr 239.255.255.250 udp dport 1900 accept`, ci.Name, src)},
				"responses to clients":   {has[transport.ClientSSDP] && caps.Search, fmt.Sprintf(`meta skuid "cerbix-relay" oifname "%s" ip saddr %s udp sport 1900 ip daddr %s accept`, ci.Name, ci.Address, src)},
				"NOTIFY to clients":      {has[transport.ClientSSDP] && caps.Notify, fmt.Sprintf(`meta skuid "cerbix-relay" oifname "%s" ip saddr %s udp sport 1900 ip daddr 239.255.255.250 udp dport 1900 accept`, ci.Name, ci.Address)},
				"device NOTIFY":          {has[transport.DeviceSSDP], fmt.Sprintf(`iifname "%s" ip saddr %s ip daddr 239.255.255.250 udp dport 1900 accept`, di.Name, set(notify))},
				"device responses":       {has[transport.DeviceQuery], fmt.Sprintf(`iifname "%s" ip saddr %s ip daddr %s udp dport %d accept`, di.Name, set(query), di.Address, cfg.SSDP.QueryPort)},
				"M-SEARCH to devices":    {has[transport.DeviceQuery], fmt.Sprintf(`meta skuid "cerbix-relay" oifname "%s" ip saddr %s udp sport %d ip daddr 239.255.255.250 udp dport 1900 accept`, di.Name, di.Address, cfg.SSDP.QueryPort)},
				"client Wake-on-LAN":     {has[transport.ClientWake], fmt.Sprintf(`iifname "%s" ip saddr %s ip daddr %s udp dport %d accept`, ci.Name, src, ci.Broadcast, cfg.WoL.Port)},
				"Wake-on-LAN to devices": {has[transport.DeviceWake], fmt.Sprintf(`meta skuid "cerbix-relay" oifname "%s" ip saddr %s ip daddr %s udp dport 9 accept`, di.Name, di.Address, di.Broadcast)},
			}
			for comment, w := range want {
				got := ruleLine(t, r, comment)
				if !w.on {
					if got != "" {
						t.Fatal("rule for a socket that is not opened:", got)
					}
					continue
				}
				if got != w.rule+` comment "`+comment+`"` {
					t.Fatalf("%s:\n got %s\nwant %s", comment, got, w.rule)
				}
			}
			if strings.Contains(r, "{  }") || strings.Contains(r, "saddr  ") {
				t.Fatal("empty address set", r)
			}
		})
	}
}

// TestRulesetAdversarialValues: configuration-derived text reaches the ruleset
// only through validated interface names (quoted, [A-Za-z0-9._-], at most 15
// bytes) and canonical IPv4 values and integers. Values that could break out of
// a quoted string, a set or a statement are rejected before any text is
// generated.
func TestRulesetAdversarialValues(t *testing.T) {
	for _, name := range []string{
		`a"b`, `a" accept #`, "a;b", "a b", "a{b", "a}b", "a\nb", "a\\b", "a@b", "a$b", "a#b",
		"a*b", "a,b", "a'b", "a\tb", "a\x00b", "é0", "", ".", "..", "abcdefghijklmnop",
	} {
		for _, side := range []string{"client", "device"} {
			cfg := example(t)
			if side == "client" {
				cfg.Interfaces.Client.Name = name
			} else {
				cfg.Interfaces.Device.Name = name
			}
			if r, err := Ruleset(cfg); err == nil || r != "" {
				t.Fatalf("%s name %q accepted", side, name)
			}
		}
	}
	mapped := example(t)
	mapped.Interfaces.Client.Address = netip.MustParseAddr("::ffff:192.0.2.2")
	v6src := example(t)
	v6src.ClientSources = []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")}
	v6dev := example(t)
	v6dev.Devices = append([]config.Device(nil), v6dev.Devices...)
	v6dev.Devices[0].Address = netip.MustParseAddr("2001:db8::10")
	for name, cfg := range map[string]config.Config{"mapped interface": mapped, "ipv6 source": v6src, "ipv6 device": v6dev} {
		if r, err := Ruleset(cfg); err == nil || r != "" {
			t.Fatal(name, "accepted")
		}
	}
	// Valid edge names stay inside one quoted token.
	for _, name := range []string{"-x", "a.b-c_9", "...", "abcdefghijklmno"} {
		cfg := example(t)
		cfg.Interfaces.Client.Name = name
		r := rules(t, cfg)
		if !strings.Contains(r, `iifname { "`+name+`", "device0" } jump protected_input`) || !strings.Contains(r, ReadyPrefix+name+" 192.0.2.2/24 up\n") {
			t.Fatal(name, r)
		}
	}
	// Every quoted string in every topology is a constant or a valid name.
	for vn, cfg := range variants(t) {
		r := rules(t, cfg)
		for _, line := range strings.Split(r, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if strings.Count(line, `"`)%2 != 0 {
				t.Fatal(vn, "unbalanced quotes", line)
			}
			for _, c := range line {
				if c > 0x7e || c < 0x20 && c != '\t' {
					t.Fatal(vn, "control or non-ASCII byte", line)
				}
			}
			if strings.ContainsAny(line, ";") && !strings.Contains(line, "type filter hook") {
				t.Fatal(vn, "statement separator outside chain headers", line)
			}
		}
	}
}

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func example(t testing.TB) []byte {
	t.Helper()
	b, err := os.ReadFile("../../configs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func decode(data []byte) (Config, error) { return Decode(bytes.NewReader(data)) }
func mustDecode(t testing.TB, data []byte) Config {
	t.Helper()
	c, err := decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func check(t *testing.T, data []byte, wantCode string) Config {
	t.Helper()
	before := bytes.Clone(data)
	a, err := decode(data)
	b, err2 := decode(data)
	if !reflect.DeepEqual(a, b) || errorText(err) != errorText(err2) {
		t.Fatal("nondeterministic decode")
	}
	if !bytes.Equal(data, before) {
		t.Fatal("input modified")
	}
	if wantCode == "" {
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	var e *Error
	if !errors.As(err, &e) || e.Code != wantCode {
		t.Fatalf("got %v, want code %s", err, wantCode)
	}
	if !reflect.DeepEqual(a, Config{}) {
		t.Fatal("partial result on error")
	}
	return a
}
func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestExamplesAndDefaults(t *testing.T) {
	c := check(t, example(t), "")
	if c.SSDP.QueryPort != 41900 || c.WoL.Port != 9 || c.WoL.Cooldown != 2*time.Second || c.Limits.MaxDevices != 64 {
		t.Fatal("wrong values")
	}
	minimal := check(t, []byte(`{"schema_version":1}`), "")
	if minimal.SSDP.Enabled || minimal.WoL.Enabled || minimal.Interfaces != nil || len(minimal.Devices) != 0 || len(minimal.ClientSources) != 0 || minimal.Directions != (Directions{}) {
		t.Fatal("default deny violated")
	}
	if minimal.LoggingLevel != "info" || minimal.SSDP.PendingTTL != 10*time.Second || minimal.Limits.SearchGlobal != (Rate{50, 100}) {
		t.Fatal("wrong defaults")
	}
	check(t, []byte(`{"schema_version":1,"ssdp":{},"wol":{"enabled":false},"limits":{},"logging":{}}`), "")
	// A valid supplementary Unicode pair is not rejected as invalid encoding;
	// it is rejected by the ASCII identifier contract instead.
	check(t, bytes.Replace(example(t), []byte(`"screen-example"`), []byte(`"\ud83d\ude00"`), 1), "identifier")
}

func TestJSONRejections(t *testing.T) {
	cases := []struct{ name, raw, code string }{
		{"empty", "", "syntax"}, {"whitespace", " \n\t", "syntax"},
		{"array", `[]`, "type"}, {"string", `"text"`, "type"}, {"bool", `true`, "type"}, {"number", `1`, "type"}, {"null", `null`, "null"},
		{"bad-object", `{`, "syntax"}, {"missing-version", `{}`, "required"}, {"version", `{"schema_version":2}`, "range"},
		{"version-zero", `{"schema_version":0}`, "range"}, {"string-number", `{"schema_version":"1"}`, "type"},
		{"float", `{"schema_version":1.0}`, "integer"}, {"exponent", `{"schema_version":1e0}`, "integer"},
		{"overflow", `{"schema_version":9223372036854775808}`, "integer"},
		{"negative", `{"schema_version":-1}`, "range"},
		{"duplicate", `{"schema_version":1,"schema_version":1}`, "duplicate"},
		{"escaped-duplicate", `{"schema_version":1,"schema_\u0076ersion":1}`, "duplicate"},
		{"case", `{"Schema_version":1}`, "unknown"},
		{"unknown", `{"schema_version":1,"secret-field":1}`, "unknown"},
		{"nested-duplicate", `{"schema_version":1,"wol":{"enabled":false,"enabled":true}}`, "duplicate"},
		{"nested-case", `{"schema_version":1,"wol":{"Enabled":false}}`, "unknown"},
		{"nested-unknown", `{"schema_version":1,"limits":{"config_bytes":1}}`, "unknown"},
		{"depth-knob", `{"schema_version":1,"limits":{"json_depth":1}}`, "unknown"},
		{"null-object", `{"schema_version":1,"wol":null}`, "null"},
		{"null-primitive", `{"schema_version":null}`, "null"},
		{"null-element", `{"schema_version":1,"client_sources":[null]}`, "null"},
		{"wrong-object", `{"schema_version":1,"wol":[]}`, "type"},
		{"wrong-array", `{"schema_version":1,"devices":{}}`, "type"},
		{"wrong-bool", `{"schema_version":1,"wol":{"enabled":0}}`, "type"},
		{"wrong-string", `{"schema_version":1,"logging":{"level":true}}`, "type"},
		{"concat", `{"schema_version":1}{"schema_version":1}`, "trailing"},
		{"trailing", `{"schema_version":1} private`, "trailing"},
		{"comma", `{"schema_version":1,}`, "syntax"},
		{"comment", `{"schema_version":1}//comment`, "trailing"},
		{"surrogate-high", `{"schema_version":1,"logging":{"level":"\ud800"}}`, "encoding"},
		{"surrogate-low", `{"schema_version":1,"logging":{"level":"\udc00"}}`, "encoding"},
		{"surrogate-wrong", `{"schema_version":1,"logging":{"level":"\ud800\u0041"}}`, "encoding"},
		{"bad-unicode", `{"schema_version":1,"logging":{"level":"\uZZZZ"}}`, "encoding"},
		{"short-unicode", `{"schema_version":1,"logging":{"level":"\u12`, "encoding"},
		{"bad-escape", `{"schema_version":1,"logging":{"level":"\x"}}`, "syntax"},
		{"trailing-slash", `{"schema_version":1,"logging":{"level":"\`, "encoding"},
		{"empty-direction", `{"schema_version":1,"directions":{"wake":""}}`, "direction"},
		{"disabled-invalid", `{"schema_version":1,"wol":{"enabled":false,"send_count":0}}`, "range"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) { check(t, []byte(tt.raw), tt.code) })
	}
	check(t, []byte{'{', '"', 0xff, '"', ':', '1', '}'}, "encoding")
	check(t, []byte(`{"schema_version":1,"logging":{"level":"`+strings.Repeat("a", 1025)+`"}}`), "string_size")
	check(t, []byte(`{"schema_version":1,"`+strings.Repeat("k", 65)+`":0}`), "key_size")
	check(t, append([]byte(`{"schema_version":1}`), bytes.Repeat([]byte(" "), MaxBytes)...), "size")
	padded := append([]byte(`{"schema_version":1}`), bytes.Repeat([]byte(" "), MaxBytes-len(`{"schema_version":1}`))...)
	check(t, padded, "")
	check(t, bytes.Replace(example(t), []byte(`"screen-example"`), []byte(`"\\ud800"`), 1), "identifier")
	check(t, []byte(`{"schema_\u0076ersion":1}`), "")
}

// map-based mutations are confined to tests; production has no generic model.
func edit(t testing.TB, base []byte, path []string, value any, remove bool) []byte {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(base, &v); err != nil {
		t.Fatal(err)
	}
	obj := v
	for _, k := range path[:len(path)-1] {
		next, ok := obj[k].(map[string]any)
		if !ok {
			next = make(map[string]any)
			obj[k] = next
		}
		obj = next
	}
	key := path[len(path)-1]
	if remove {
		delete(obj, key)
	} else {
		obj[key] = value
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestRequiredAndWireSemantics(t *testing.T) {
	base := example(t)
	for _, path := range [][]string{
		{"schema_version"}, {"interfaces"}, {"interfaces", "client"}, {"interfaces", "device"},
		{"interfaces", "client", "name"}, {"interfaces", "client", "address"}, {"interfaces", "client", "prefix"}, {"interfaces", "client", "broadcast"},
		{"client_sources"}, {"devices"}, {"directions", "search"}, {"directions", "response"}, {"directions", "notify"}, {"directions", "wake"},
		{"ssdp", "query_port"}, {"wol", "port"},
	} {
		t.Run(strings.Join(path, "/"), func(t *testing.T) { check(t, edit(t, base, path, nil, true), "required") })
	}
	for _, path := range [][]string{{"interfaces", "device", "name"}, {"interfaces", "device", "address"}, {"interfaces", "device", "prefix"}, {"interfaces", "device", "broadcast"}} {
		check(t, edit(t, base, path, nil, true), "required")
	}
	cases := []struct {
		path  []string
		value any
		code  string
	}{
		{[]string{"interfaces", "client", "name"}, "", "interface"},
		{[]string{"interfaces", "client", "address"}, "2001:db8::1", "address"},
		{[]string{"interfaces", "client", "address"}, "::ffff:192.0.2.2", "address"},
		{[]string{"interfaces", "client", "prefix"}, "192.0.2.1/24", "prefix"},
		{[]string{"interfaces", "client", "prefix"}, "192.0.2.2/32", "prefix"},
		{[]string{"interfaces", "client", "broadcast"}, "192.0.2.254", "broadcast"},
		{[]string{"interfaces", "client", "broadcast"}, "255.255.255.255", "broadcast"},
		{[]string{"ssdp", "query_port"}, 1023, "range"}, {[]string{"ssdp", "query_port"}, 1900, "port"},
		{[]string{"ssdp", "query_port"}, 65536, "range"}, {[]string{"ssdp", "query_port"}, 0, "range"},
		{[]string{"wol", "port"}, 7, "range"}, {[]string{"wol", "cooldown_ms"}, 1999, "range"},
		{[]string{"ssdp", "pending_ttl_ms"}, 5999, "duration"},
		{[]string{"wol", "retry_count"}, 1, "range"},
		{[]string{"directions", "wake"}, "device-to-client", "direction"},
		{[]string{"logging", "level"}, "INFO", "level"},
		{[]string{"limits", "pending_total"}, 1, "relation"},
		{[]string{"limits", "search_global"}, map[string]any{"per_second": 1, "burst": 1}, "relation"},
		{[]string{"client_sources"}, []string{"198.51.100.0/24"}, "prefix"},
		{[]string{"client_sources"}, []string{"192.0.2.0/24", "192.0.2.1/32"}, "overlap"},
		{[]string{"client_sources"}, []string{}, "required"},
		{[]string{"devices"}, []string{}, "required"},
	}
	for i, tt := range cases {
		t.Run(index("case", i), func(t *testing.T) { check(t, edit(t, base, tt.path, tt.value, false), tt.code) })
	}
	// Optional disabled objects are still semantically validated.
	disabled := edit(t, base, []string{"ssdp", "enabled"}, false, false)
	check(t, edit(t, disabled, []string{"ssdp", "query_port"}, 1900, false), "port")
	// Lower/upper approved boundaries are accepted where cross constraints permit.
	for _, port := range []int{1024, 65535} {
		check(t, edit(t, base, []string{"ssdp", "query_port"}, port, false), "")
	}
	for _, ttl := range []int{6000, 10000} {
		check(t, edit(t, base, []string{"ssdp", "pending_ttl_ms"}, ttl, false), "")
	}
}

func TestSemanticValidation(t *testing.T) {
	base := example(t)
	cases := []struct {
		name   string
		change func(*Config)
		code   string
	}{
		{"version", func(c *Config) { c.SchemaVersion = 0 }, "version"},
		{"no-interfaces", func(c *Config) { c.Interfaces = nil }, "required"},
		{"same-name", func(c *Config) { c.Interfaces.Device.Name = c.Interfaces.Client.Name }, "overlap"},
		{"overlap", func(c *Config) { c.Interfaces.Device = c.Interfaces.Client; c.Interfaces.Device.Name = "other0" }, "overlap"},
		{"name-too-long", func(c *Config) { c.Interfaces.Client.Name = strings.Repeat("a", 16) }, "interface"},
		{"name-dot", func(c *Config) { c.Interfaces.Client.Name = ".." }, "interface"},
		{"name-slash", func(c *Config) { c.Interfaces.Client.Name = "bad/name" }, "interface"},
		{"prefix-v6", func(c *Config) { c.Interfaces.Client.Prefix = netip.MustParsePrefix("2001:db8::/64") }, "prefix"},
		{"prefix-zero", func(c *Config) { c.Interfaces.Client.Prefix = netip.MustParsePrefix("0.0.0.0/0") }, "prefix"},
		{"source-v6", func(c *Config) { c.ClientSources[0] = netip.MustParsePrefix("2001:db8::/64") }, "prefix"},
		{"device-local", func(c *Config) { c.Devices[0].Address = c.Interfaces.Device.Address }, "address"},
		{"device-outside", func(c *Config) { c.Devices[0].Address = netip.MustParseAddr("203.0.113.1") }, "address"},
		{"empty-id", func(c *Config) { c.Devices[0].ID = "" }, "identifier"},
		{"duplicate-device", func(c *Config) { c.Devices = append(c.Devices, c.Devices[0]) }, "duplicate"},
		{"duplicate-ip", func(c *Config) { d := c.Devices[0]; d.ID = "second"; c.Devices = append(c.Devices, d) }, "duplicate"},
		{"duplicate-mac", func(c *Config) {
			d := c.Devices[0]
			d.ID = "second"
			d.Address = netip.MustParseAddr("198.51.100.11")
			d.SSDP = nil
			c.Devices = append(c.Devices, d)
		}, "duplicate"},
		{"unknown-profile", func(c *Config) { c.Devices[0].SSDP.Profile = "unknown" }, "profile"},
		{"empty-st", func(c *Config) { c.Devices[0].SSDP.ST = []string{""} }, "text"},
		{"st-control", func(c *Config) { c.Devices[0].SSDP.ST = []string{"urn:test\n"} }, "text"},
		{"st-long", func(c *Config) { c.Devices[0].SSDP.ST = []string{strings.Repeat("a", 257)} }, "text"},
		{"st-many", func(c *Config) { c.Devices[0].SSDP.ST = make([]string, 17) }, "items"},
		{"duplicate-st", func(c *Config) { c.Devices[0].SSDP.ST = []string{"urn:test", "urn:test"} }, "duplicate"},
		{"nts-unknown", func(c *Config) { c.Devices[0].SSDP.NTS = []string{"all"} }, "nts"},
		{"location-missing", func(c *Config) { c.Devices[0].SSDP.Location = nil }, "required"},
		{"host-empty", func(c *Config) { c.Devices[0].SSDP.Location.Hosts = nil }, "host"},
		{"host-other", func(c *Config) { c.Devices[0].SSDP.Location.Hosts[0] = netip.MustParseAddr("198.51.100.11") }, "host"},
		{"schemes-empty", func(c *Config) { c.Devices[0].SSDP.Location.Schemes = nil }, "items"},
		{"scheme-bad", func(c *Config) { c.Devices[0].SSDP.Location.Schemes = []string{"ftp"} }, "scheme"},
		{"schemes-duplicate", func(c *Config) { c.Devices[0].SSDP.Location.Schemes = []string{"http", "http"} }, "duplicate"},
		{"ports-empty", func(c *Config) { c.Devices[0].SSDP.Location.Ports = nil }, "items"},
		{"port-zero", func(c *Config) { c.Devices[0].SSDP.Location.Ports = []uint16{0} }, "port"},
		{"ports-duplicate", func(c *Config) { c.Devices[0].SSDP.Location.Ports = []uint16{80, 80} }, "duplicate"},
		{"mac-zero", func(c *Config) { c.Devices[0].WoL.MAC = [6]byte{} }, "mac"},
		{"mac-group", func(c *Config) { c.Devices[0].WoL.MAC[0] = 3 }, "mac"},
		{"mac-broadcast", func(c *Config) { c.Devices[0].WoL.MAC = [6]byte{255, 255, 255, 255, 255, 255} }, "mac"},
		{"submillisecond", func(c *Config) { c.WoL.SendInterval = time.Millisecond + 1 }, "duration"},
		{"negative-duration", func(c *Config) { c.WoL.Cooldown = -1 }, "duration"},
		{"duration-overflow", func(c *Config) { c.WoL.Cooldown = time.Duration(1<<63 - 1) }, "duration"},
		{"invalid-port", func(c *Config) { c.WoL.Port = 7 }, "port"},
		{"missing-ssdp-port", func(c *Config) { c.SSDP.QueryPort = 0 }, "required"},
		{"query-privileged", func(c *Config) { c.SSDP.QueryPort = 9 }, "port"},
		{"missing-wol-port", func(c *Config) { c.WoL.Port = 0 }, "required"},
		{"devices-limit", func(c *Config) { c.Devices = make([]Device, 65) }, "items"},
		{"sources-limit", func(c *Config) { c.ClientSources = make([]netip.Prefix, 65) }, "items"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			c := mustDecode(t, base)
			tt.change(&c)
			before := errorText(Validate(c))
			err := Validate(c)
			var e *Error
			if !errors.As(err, &e) || e.Code != tt.code || before != errorText(err) {
				t.Fatalf("got %v want %s", err, tt.code)
			}
		})
	}
	for _, addr := range []string{"0.0.0.0", "0.1.2.3", "127.0.0.1", "169.254.1.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "192.0.2.0", "192.0.2.255"} {
		t.Run(addr, func(t *testing.T) {
			c := mustDecode(t, base)
			c.Interfaces.Client.Address = netip.MustParseAddr(addr)
			if Validate(c) == nil {
				t.Fatal("bad endpoint accepted")
			}
		})
	}
}

func TestOwnershipDefaultDenyAndPrecedence(t *testing.T) {
	raw := example(t)
	a := mustDecode(t, raw)
	b := mustDecode(t, raw)
	clear(raw)
	a.Interfaces.Client.Name = "changed"
	a.ClientSources[0] = netip.Prefix{}
	a.Devices[0].SSDP.ST[0] = "changed"
	a.Devices[0].SSDP.Location.Ports[0] = 1
	a.Devices[0].WoL.MAC[0] = 6
	if b.Interfaces.Client.Name != "client0" || b.Devices[0].SSDP.ST[0] == "changed" || b.Devices[0].SSDP.Location.Ports[0] != 8080 || b.Devices[0].WoL.MAC[0] != 2 {
		t.Fatal("aliased configs")
	}
	base := example(t)
	// Removing allowlists never synthesizes replacement permissions.
	c := mustDecode(t, base)
	c.Devices[0].SSDP.ST = nil
	c.Devices[0].SSDP.NT = nil
	c.Devices[0].SSDP.NTS = nil
	c.Devices[0].SSDP.Location = nil
	c.Devices[0].WoL = nil
	c.Directions = Directions{}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	c.Devices[0].SSDP.NT = []string{"urn:example"}
	c.Devices[0].SSDP.NTS = []string{"ssdp:byebye"}
	c.Directions.Notify = DeviceToClient
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	// Fixed precedence on semantic errors, independent of JSON object ordering.
	for _, s := range []string{`{"schema_version":1,"logging":{"level":"bad"},"ssdp":{"query_port":1900}}`, `{"ssdp":{"query_port":1900},"schema_version":1,"logging":{"level":"bad"}}`} {
		_, err := decode([]byte(s))
		if errorText(err) != "config: port at $.ssdp.query_port" {
			t.Fatal(err)
		}
	}
	_, err := decode([]byte(`{"schema_version":1,"DO_NOT_DISCLOSE_123":"DO_NOT_DISCLOSE_456"}`))
	if strings.Contains(errorText(err), "DO_NOT_DISCLOSE") {
		t.Fatal("input leaked")
	}
}

type countedReader struct{ count int }

func (r *countedReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	r.count += len(p)
	return len(p), nil
}

type badReader struct{}

func (badReader) Read([]byte) (int, error) { return 0, errors.New("DO_NOT_DISCLOSE") }
func TestReadersAndDepth(t *testing.T) {
	r := &countedReader{}
	_, err := Decode(r)
	if errorText(err) != "config: size at $" || r.count != MaxBytes+1 {
		t.Fatalf("unbounded read: %d %v", r.count, err)
	}
	if _, err := Decode(badReader{}); errorText(err) != "config: read at $" {
		t.Fatal(err)
	}
	if _, err := Decode(nil); errorText(err) != "config: read at $" {
		t.Fatal(err)
	}
	// The schema itself is shallower than MaxDepth. Exercise the scanner's
	// independent ceiling with a synthetic nested array schema.
	typ := reflect.TypeOf(int64(0))
	for i := 0; i < MaxDepth; i++ {
		typ = reflect.SliceOf(typ)
	}
	raw := strings.Repeat("[", MaxDepth) + "1" + strings.Repeat("]", MaxDepth)
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	if err := scan(d, typ, "$", 0); err != nil {
		t.Fatal(err)
	}
	typ = reflect.SliceOf(typ)
	raw = "[" + raw + "]"
	d = json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	if err := scan(d, typ, "$", 0); err == nil {
		t.Fatal("depth accepted")
	}
}

// With SSDP and WoL both enabled, ssdp_queue must exceed the protected Wake
// reserve min(wol_queue, devices); otherwise the plan is rejected explicitly
// rather than silently disabling either protocol.
func TestSSDPQueueCoversWakeReserve(t *testing.T) {
	c := mustDecode(t, example(t))
	if !c.SSDP.Enabled || !c.WoL.Enabled || len(c.Devices) == 0 {
		t.Fatal("example must enable SSDP and WoL")
	}
	l := min(c.Limits.WoLQueue, len(c.Devices))
	for _, tc := range []struct {
		q, wolQueue int
		ssdp, wol   bool
		ok          bool
	}{
		{l, c.Limits.WoLQueue, true, true, false},
		{l + 1, c.Limits.WoLQueue, true, true, true},
		{1, 1, true, true, false},
		{2, 1, true, true, true},
		{1, c.Limits.WoLQueue, true, false, true},
	} {
		x := c
		x.Limits.SSDPQueue, x.Limits.WoLQueue = tc.q, tc.wolQueue
		x.WoL.Enabled = tc.wol
		if !tc.wol {
			x.Directions.Wake = ""
			x.Devices = append([]Device(nil), c.Devices...)
			for i := range x.Devices {
				x.Devices[i].WoL = nil
			}
		}
		err := Validate(x)
		if (err == nil) != tc.ok {
			t.Fatal(tc, err)
		}
		if err != nil && err.Error() != "config: relation at $.limits.ssdp_queue" {
			t.Fatal(err)
		}
	}
}

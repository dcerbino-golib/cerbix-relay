package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestNumericFields(t *testing.T) {
	base := example(t)
	for _, tt := range []struct {
		path     []string
		min, max int
	}{
		{[]string{"limits", "max_devices"}, 1, 64},
		{[]string{"limits", "ssdp_datagram_bytes"}, 1, 8192},
		{[]string{"limits", "ssdp_messages"}, 1, 8},
		{[]string{"limits", "ssdp_headers"}, 1, 64},
		{[]string{"limits", "ssdp_line_bytes"}, 1, 1024},
		{[]string{"limits", "pending_total"}, 1, 1024},
		{[]string{"limits", "pending_per_client"}, 1, 16},
		{[]string{"limits", "response_packets_per_request"}, 1, 64},
		{[]string{"limits", "response_bytes_per_request"}, 1, 65536},
		{[]string{"limits", "dedup_entries"}, 1, 4096},
		{[]string{"limits", "ssdp_queue"}, 1, 128},
		{[]string{"limits", "wol_queue"}, 1, 64},
		{[]string{"limits", "search_per_client", "per_second"}, 1, 5},
		{[]string{"limits", "search_per_client", "burst"}, 1, 10},
		{[]string{"limits", "search_global", "per_second"}, 1, 50},
		{[]string{"limits", "search_global", "burst"}, 1, 100},
		{[]string{"limits", "responses_per_device", "per_second"}, 1, 50},
		{[]string{"limits", "responses_per_device", "burst"}, 1, 100},
		{[]string{"limits", "responses_global", "per_second"}, 1, 100},
		{[]string{"limits", "responses_global", "burst"}, 1, 200},
		{[]string{"ssdp", "multicast_ttl"}, 1, 2},
		{[]string{"ssdp", "mx_max_seconds"}, 1, 5},
		{[]string{"ssdp", "pending_ttl_ms"}, 1, 10000},
		{[]string{"ssdp", "dedup_window_ms"}, 1, 1000},
		{[]string{"ssdp", "query_port"}, 1024, 65535},
		{[]string{"wol", "port"}, 9, 9},
		{[]string{"wol", "send_count"}, 1, 3},
		{[]string{"wol", "retry_count"}, 0, 0},
		{[]string{"wol", "send_interval_ms"}, 1, 1000},
		{[]string{"wol", "cooldown_ms"}, 2000, 60000},
	} {
		t.Run(strings.Join(tt.path, "/"), func(t *testing.T) {
			for _, n := range []int{tt.min - 1, tt.max + 1} {
				check(t, edit(t, base, tt.path, n, false), "range")
			}
			// Every quantity is optional except explicit active ports.
			if tt.path[len(tt.path)-1] != "query_port" && tt.path[len(tt.path)-1] != "port" {
				check(t, edit(t, base, tt.path, nil, true), "")
			}
		})
	}
	// Distinct relational constraints, including reductions with their peers.
	for _, limits := range []string{
		`{"ssdp_datagram_bytes":100}`, `{"response_bytes_per_request":100}`,
		`{"responses_global":{"per_second":1}}`, `{"responses_global":{"burst":1}}`,
		`{"search_global":{"burst":1}}`,
	} {
		raw := []byte(`{"schema_version":1,"limits":` + limits + `}`)
		check(t, raw, "relation")
	}
	check(t, []byte(`{"schema_version":1,"limits":{"ssdp_datagram_bytes":1,"ssdp_line_bytes":1,"response_bytes_per_request":1,"pending_total":1,"pending_per_client":1,"search_global":{"per_second":1,"burst":1},"search_per_client":{"per_second":1,"burst":1},"responses_global":{"per_second":1,"burst":1},"responses_per_device":{"per_second":1,"burst":1}}}`), "")
}

func deviceEdit(t testing.TB, path []string, value any, remove bool) []byte {
	t.Helper()
	var all map[string]any
	if err := json.Unmarshal(example(t), &all); err != nil {
		t.Fatal(err)
	}
	d := all["devices"].([]any)[0].(map[string]any)
	for _, k := range path[:len(path)-1] {
		d = d[k].(map[string]any)
	}
	key := path[len(path)-1]
	if remove {
		delete(d, key)
	} else {
		d[key] = value
	}
	b, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestDeviceWireFields(t *testing.T) {
	for _, path := range [][]string{{"id"}, {"address"}, {"ssdp", "profile"}, {"wol", "mac"}, {"ssdp", "location"}} {
		check(t, deviceEdit(t, path, nil, true), "required")
	}
	for _, tt := range []struct {
		path  []string
		value any
		code  string
	}{
		{[]string{"address"}, "::ffff:198.51.100.10", "address"},
		{[]string{"address"}, "not-an-address", "address"},
		{[]string{"ssdp", "profile"}, "custom", "profile"},
		{[]string{"ssdp", "location", "hosts"}, []string{}, "host"},
		{[]string{"ssdp", "location", "schemes"}, []string{}, "items"},
		{[]string{"ssdp", "location", "ports"}, []int{}, "items"},
		{[]string{"ssdp", "location", "ports"}, []int{0}, "range"},
		{[]string{"ssdp", "location", "ports"}, []int{65536}, "range"},
		{[]string{"wol", "mac"}, "00:00:00:00:00:00", "mac"},
		{[]string{"wol", "mac"}, "ff:ff:ff:ff:ff:ff", "mac"},
		{[]string{"wol", "mac"}, "03:00:00:00:00:10", "mac"},
		{[]string{"wol", "mac"}, "02-00-00-00-00-10", "mac"},
		{[]string{"wol", "mac"}, "02:00:00:00:00:GG", "mac"},
		{[]string{"wol", "mac"}, "02:00:00:00:00:1", "mac"},
		{[]string{"wol", "mac"}, "+2:00:00:00:00:10", "mac"},
		{[]string{"ssdp", "st"}, []string{"private-value invalid"}, "text"},
	} {
		t.Run(strings.Join(tt.path, "/")+fmt.Sprint(tt.value), func(t *testing.T) { check(t, deviceEdit(t, tt.path, tt.value, false), tt.code) })
	}
	for _, path := range [][]string{{"id"}, {"address"}, {"ssdp", "profile"}, {"wol", "mac"}, {"ssdp", "location", "hosts"}, {"ssdp", "location", "schemes"}, {"ssdp", "location", "ports"}} {
		check(t, deviceEdit(t, path, nil, false), "null")
	}
	check(t, deviceEdit(t, []string{"wol", "mac"}, "02:00:00:00:00:AB", false), "")
	check(t, deviceEdit(t, []string{"ssdp", "nts"}, []string{"ssdp:alive", "ssdp:update", "ssdp:byebye"}, false), "")
}

func nearLimit(t testing.TB) []byte {
	t.Helper()
	var root map[string]any
	if err := json.Unmarshal(example(t), &root); err != nil {
		t.Fatal(err)
	}
	seed, _ := json.Marshal(root["devices"].([]any)[0])
	devices := make([]any, 64)
	for i := range devices {
		var dev map[string]any
		if err := json.Unmarshal(seed, &dev); err != nil {
			t.Fatal(err)
		}
		dev["id"] = fmt.Sprintf("screen-%02d", i)
		addr := fmt.Sprintf("198.51.100.%d", i+10)
		dev["address"] = addr
		dev["wol"].(map[string]any)["mac"] = fmt.Sprintf("02:00:00:00:01:%02x", i)
		dev["ssdp"].(map[string]any)["location"].(map[string]any)["hosts"] = []string{addr}
		devices[i] = dev
	}
	root["devices"] = devices
	sources := make([]string, 64)
	for i := range sources {
		sources[i] = fmt.Sprintf("192.0.2.%d/32", i+10)
	}
	root["client_sources"] = sources
	data, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > MaxBytes {
		t.Fatal("synthetic fixture too large")
	}
	return append(data, bytes.Repeat([]byte(" "), MaxBytes-len(data))...)
}
func TestCollectionBoundaries(t *testing.T) {
	check(t, nearLimit(t), "")
	check(t, []byte(`{"schema_version":1,"client_sources":[`+strings.Repeat(`"192.0.2.0/24",`, 64)+`"192.0.2.0/24"]}`), "items")
	c := mustDecode(t, example(t))
	c.Devices[0].SSDP.NT = make([]string, 17)
	if Validate(c) == nil {
		t.Fatal("NT count")
	}
	c = mustDecode(t, example(t))
	c.Devices[0].SSDP.NTS = make([]string, 4)
	if Validate(c) == nil {
		t.Fatal("NTS count")
	}
	c = mustDecode(t, example(t))
	c.Devices[0].SSDP.Location.Ports = make([]uint16, 17)
	if Validate(c) == nil {
		t.Fatal("ports count")
	}
	// Both protocols are independent; partial allowlists never imply peers.
	for _, which := range []string{"ssdp", "wol"} {
		b := edit(t, example(t), []string{which, "enabled"}, false, false)
		check(t, b, "")
	}
	c = mustDecode(t, example(t))
	c.Devices[0].SSDP.Profile = Strict
	c.SSDP.MXMaxSeconds = 1
	c.SSDP.PendingTTL = 2 * time.Second
	c.WoL.SendCount = 1
	c.WoL.SendInterval = time.Second
	c.WoL.Cooldown = time.Minute
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	c.ClientSources = []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
}

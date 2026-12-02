package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Contract literals, deliberately independent of runtime defaults and Validate.
var limitCeilings = map[string]int64{
	"MaxDevices": 64, "SSDPDatagramBytes": 8192, "SSDPMessages": 8, "SSDPHeaders": 64, "SSDPLineBytes": 1024,
	"PendingTotal": 1024, "PendingPerClient": 16, "ResponsePacketsPerRequest": 64, "ResponseBytesPerRequest": 65536,
	"DedupEntries": 4096, "SSDPQueue": 128, "WoLQueue": 64,
}
var rateCeilings = map[string][2]int64{"SearchPerClient": {5, 10}, "SearchGlobal": {50, 100}, "ResponsesPerDevice": {50, 100}, "ResponsesGlobal": {100, 200}}

func independentConfigInvariant(t testing.TB, c Config) {
	t.Helper()
	if c.SchemaVersion != 1 || len(c.Devices) > c.Limits.MaxDevices || len(c.ClientSources) > 64 {
		t.Fatal("version/cardinality oracle")
	}
	v := reflect.ValueOf(c.Limits)
	for i := 0; i < v.NumField(); i++ {
		name := v.Type().Field(i).Name
		x := v.Field(i)
		if x.Kind() == reflect.Int {
			n := x.Int()
			cap, ok := limitCeilings[name]
			if !ok || n < 1 || n > cap {
				t.Fatal("limit oracle", name)
			}
		} else {
			cap, ok := rateCeilings[name]
			for j := 0; j < 2; j++ {
				if !ok || x.Field(j).Int() < 1 || x.Field(j).Int() > cap[j] {
					t.Fatal("rate oracle", name)
				}
			}
		}
	}
	l := c.Limits
	for _, p := range [][2]int{{l.SSDPLineBytes, l.SSDPDatagramBytes}, {l.PendingPerClient, l.PendingTotal}, {l.SSDPDatagramBytes, l.ResponseBytesPerRequest}, {l.SearchPerClient.PerSecond, l.SearchGlobal.PerSecond}, {l.SearchPerClient.Burst, l.SearchGlobal.Burst}, {l.ResponsesPerDevice.PerSecond, l.ResponsesGlobal.PerSecond}, {l.ResponsesPerDevice.Burst, l.ResponsesGlobal.Burst}} {
		if p[0] > p[1] {
			t.Fatal("cross-limit oracle")
		}
	}
	if c.SSDP.MXMaxSeconds < 1 || c.SSDP.MXMaxSeconds > 5 || c.SSDP.MulticastTTL < 1 || c.SSDP.MulticastTTL > 2 {
		t.Fatal("SSDP numeric oracle")
	}
	if c.SSDP.PendingTTL < time.Duration(c.SSDP.MXMaxSeconds+1)*time.Second || c.SSDP.PendingTTL > 10*time.Second || c.SSDP.PendingTTL%time.Millisecond != 0 {
		t.Fatal("pending oracle")
	}
	if c.WoL.SendCount < 1 || c.WoL.SendCount > 3 || c.WoL.RetryCount != 0 || c.WoL.Cooldown < 2*time.Second || c.WoL.Cooldown > time.Minute || c.WoL.SendInterval < time.Millisecond || c.WoL.SendInterval > time.Second {
		t.Fatal("WoL numeric oracle")
	}
	if c.SSDP.QueryPort != 0 && (c.SSDP.QueryPort < 1024 || c.SSDP.QueryPort == 1900) || c.SSDP.Enabled && c.SSDP.QueryPort == 0 || c.WoL.Port != 0 && c.WoL.Port != 9 || c.WoL.Enabled && c.WoL.Port != 9 {
		t.Fatal("port oracle")
	}
	if c.Interfaces != nil {
		a, b := c.Interfaces.Client, c.Interfaces.Device
		if !a.Address.Is4() || !b.Address.Is4() || !a.Prefix.Contains(a.Address) || !b.Prefix.Contains(b.Address) || a.Prefix.Overlaps(b.Prefix) || a.Name == b.Name {
			t.Fatal("network oracle")
		}
	}
	ids := map[string]bool{}
	ips := map[netip.Addr]bool{}
	macs := map[[6]byte]bool{}
	for _, d := range c.Devices {
		if ids[d.ID] || ips[d.Address] || !d.Address.Is4() {
			t.Fatal("device uniqueness oracle")
		}
		ids[d.ID] = true
		ips[d.Address] = true
		if d.WoL != nil {
			m := d.WoL.MAC
			if m == [6]byte{} || m[0]&1 != 0 || macs[m] {
				t.Fatal("MAC oracle")
			}
			macs[m] = true
		}
		if d.SSDP != nil && d.SSDP.Location != nil {
			r := d.SSDP.Location
			if len(r.Hosts) != 1 || r.Hosts[0] != d.Address || len(r.Schemes) < 1 || len(r.Schemes) > 2 || len(r.Ports) < 1 || len(r.Ports) > 16 {
				t.Fatal("location mapping oracle")
			}
		}
	}
}
func TestConsolidatedExactWireTags(t *testing.T) {
	for _, tt := range []struct {
		typ    reflect.Type
		fields string
	}{
		{reflect.TypeOf(wireConfig{}), "SchemaVersion=schema_version Interfaces=interfaces ClientSources=client_sources Directions=directions SSDP=ssdp WoL=wol Limits=limits Logging=logging Devices=devices"},
		{reflect.TypeOf(wireInterfaces{}), "Client=client Device=device"}, {reflect.TypeOf(wireInterface{}), "Name=name Address=address Prefix=prefix Broadcast=broadcast"},
		{reflect.TypeOf(wireDirections{}), "Search=search Response=response Notify=notify Wake=wake"},
		{reflect.TypeOf(wireSSDP{}), "Enabled=enabled QueryPort=query_port MulticastTTL=multicast_ttl MXMaxSeconds=mx_max_seconds PendingTTL=pending_ttl_ms DedupWindow=dedup_window_ms"},
		{reflect.TypeOf(wireWoL{}), "Enabled=enabled Port=port SendCount=send_count SendInterval=send_interval_ms Cooldown=cooldown_ms RetryCount=retry_count"},
		{reflect.TypeOf(wireLogging{}), "Level=level"}, {reflect.TypeOf(wireDevice{}), "ID=id Address=address SSDP=ssdp WoL=wol"},
		{reflect.TypeOf(wireDeviceSSDP{}), "Profile=profile ST=st NT=nt NTS=nts Location=location"}, {reflect.TypeOf(wireLocation{}), "Hosts=hosts Schemes=schemes Ports=ports"},
		{reflect.TypeOf(wireDeviceWoL{}), "MAC=mac"}, {reflect.TypeOf(wireRate{}), "PerSecond=per_second Burst=burst"},
		{reflect.TypeOf(wireLimits{}), "MaxDevices=max_devices SSDPDatagramBytes=ssdp_datagram_bytes SSDPMessages=ssdp_messages SSDPHeaders=ssdp_headers SSDPLineBytes=ssdp_line_bytes PendingTotal=pending_total PendingPerClient=pending_per_client ResponsePacketsPerRequest=response_packets_per_request ResponseBytesPerRequest=response_bytes_per_request DedupEntries=dedup_entries SSDPQueue=ssdp_queue WoLQueue=wol_queue SearchPerClient=search_per_client SearchGlobal=search_global ResponsesPerDevice=responses_per_device ResponsesGlobal=responses_global"},
	} {
		fields := strings.Fields(tt.fields)
		if tt.typ.NumField() != len(fields) {
			t.Fatal("schema cardinality", tt.typ.Name())
		}
		for _, pair := range fields {
			name, tag, _ := strings.Cut(pair, "=")
			f, ok := tt.typ.FieldByName(name)
			if !ok || f.Tag.Get("json") != tag {
				t.Fatal("schema/tag disagreement", name)
			}
		}
	}
}

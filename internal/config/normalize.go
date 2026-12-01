package config

import (
	"net/netip"
	"strconv"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

// conversion records the first error in schema order and never exposes partials.
type conversion struct{ err error }

func (c *conversion) bad(code, path string) {
	if c.err == nil {
		c.err = fail(code, path)
	}
}
func (c *conversion) text(p *string, path string) string {
	if p == nil {
		c.bad("required", path)
		return ""
	}
	return *p
}
func (c *conversion) number(p *int64, def, min, max int, path string) int {
	if p == nil {
		return def
	}
	if *p < int64(min) || *p > int64(max) {
		c.bad("range", path)
		return def
	}
	return int(*p)
}
func (c *conversion) addr(p *string, path string) netip.Addr {
	a, err := netip.ParseAddr(c.text(p, path))
	if err != nil {
		c.bad("address", path)
	}
	return a
}
func (c *conversion) prefix(p *string, path string) netip.Prefix {
	a, err := netip.ParsePrefix(c.text(p, path))
	if err != nil {
		c.bad("prefix", path)
	}
	return a
}
func (c *conversion) iface(w *wireInterface, path string) Interface {
	if w == nil {
		c.bad("required", path)
		return Interface{}
	}
	return Interface{c.text(w.Name, path+".name"), c.addr(w.Address, path+".address"), c.prefix(w.Prefix, path+".prefix"), c.addr(w.Broadcast, path+".broadcast")}
}
func (c *conversion) direction(p *string, path string) Direction {
	if p == nil {
		return ""
	}
	if *p == "" {
		c.bad("direction", path)
	}
	return Direction(*p)
}
func enabled(p *bool) bool { return p != nil && *p }
func (c *conversion) rate(w *wireRate, rate, burst int, path string) Rate {
	if w == nil {
		w = &wireRate{}
	}
	return Rate{c.number(w.PerSecond, rate, 1, rate, path+".per_second"), c.number(w.Burst, burst, 1, burst, path+".burst")}
}

func normalize(w wireConfig) (Config, error) {
	c := &conversion{}
	out := Config{SchemaVersion: c.number(w.SchemaVersion, 0, 1, 1, "$.schema_version"), LoggingLevel: "info"}
	if w.SchemaVersion == nil {
		c.bad("required", "$.schema_version")
	}
	if w.Interfaces != nil {
		out.Interfaces = &Interfaces{c.iface(w.Interfaces.Client, "$.interfaces.client"), c.iface(w.Interfaces.Device, "$.interfaces.device")}
	}
	for i, s := range w.ClientSources {
		out.ClientSources = append(out.ClientSources, c.prefix(&s, index("$.client_sources", i)))
	}
	if w.Directions != nil {
		d := w.Directions
		out.Directions = Directions{c.direction(d.Search, "$.directions.search"), c.direction(d.Response, "$.directions.response"), c.direction(d.Notify, "$.directions.notify"), c.direction(d.Wake, "$.directions.wake")}
	}
	s := w.SSDP
	if s == nil {
		s = &wireSSDP{}
	}
	out.SSDP = SSDP{
		Enabled: enabled(s.Enabled), QueryPort: uint16(c.number(s.QueryPort, 0, 1024, 65535, "$.ssdp.query_port")),
		MulticastTTL: c.number(s.MulticastTTL, 2, 1, 2, "$.ssdp.multicast_ttl"), MXMaxSeconds: c.number(s.MXMaxSeconds, 5, 1, 5, "$.ssdp.mx_max_seconds"),
		PendingTTL:  time.Duration(c.number(s.PendingTTL, 10000, 1, 10000, "$.ssdp.pending_ttl_ms")) * time.Millisecond,
		DedupWindow: time.Duration(c.number(s.DedupWindow, 1000, 1, 1000, "$.ssdp.dedup_window_ms")) * time.Millisecond,
	}
	v := w.WoL
	if v == nil {
		v = &wireWoL{}
	}
	out.WoL = WoL{
		Enabled: enabled(v.Enabled), Port: uint16(c.number(v.Port, 0, 9, 9, "$.wol.port")),
		SendCount: c.number(v.SendCount, 3, 1, 3, "$.wol.send_count"), RetryCount: c.number(v.RetryCount, 0, 0, 0, "$.wol.retry_count"),
		SendInterval: time.Duration(c.number(v.SendInterval, 200, 1, 1000, "$.wol.send_interval_ms")) * time.Millisecond,
		Cooldown:     time.Duration(c.number(v.Cooldown, 2000, 2000, 60000, "$.wol.cooldown_ms")) * time.Millisecond,
	}
	out.Limits = c.limits(w.Limits)
	if w.Logging != nil && w.Logging.Level != nil {
		out.LoggingLevel = *w.Logging.Level
	}
	for i, d := range w.Devices {
		path := index("$.devices", i)
		dev := Device{ID: c.text(d.ID, path+".id"), Address: c.addr(d.Address, path+".address")}
		if d.SSDP != nil {
			a := d.SSDP
			dev.SSDP = &DeviceSSDP{Profile: Profile(c.text(a.Profile, path+".ssdp.profile")), ST: a.ST, NT: a.NT, NTS: a.NTS}
			if a.Location != nil {
				loc := &LocationRule{Schemes: a.Location.Schemes}
				for j, h := range a.Location.Hosts {
					loc.Hosts = append(loc.Hosts, c.addr(&h, index(path+".ssdp.location.hosts", j)))
				}
				for j, p := range a.Location.Ports {
					loc.Ports = append(loc.Ports, uint16(c.number(&p, 0, 1, 65535, index(path+".ssdp.location.ports", j))))
				}
				dev.SSDP.Location = loc
			}
		}
		if d.WoL != nil {
			raw := c.text(d.WoL.MAC, path+".wol.mac")
			var mac wol.MAC
			if len(raw) != 17 {
				c.bad("mac", path+".wol.mac")
			} else {
				for j := 0; j < 6; j++ {
					n, err := strconv.ParseUint(raw[j*3:j*3+2], 16, 8)
					if err != nil || j < 5 && raw[j*3+2] != ':' {
						c.bad("mac", path+".wol.mac")
					}
					mac[j] = byte(n)
				}
			}
			dev.WoL = &DeviceWoL{MAC: mac}
		}
		out.Devices = append(out.Devices, dev)
	}
	if c.err != nil {
		return Config{}, c.err
	}
	if err := Validate(out); err != nil {
		return Config{}, err
	}
	return out, nil
}
func index(path string, i int) string { return path + "[" + strconv.Itoa(i) + "]" }

func (c *conversion) limits(w *wireLimits) Limits {
	if w == nil {
		w = &wireLimits{}
	}
	return Limits{
		MaxDevices:                c.number(w.MaxDevices, 64, 1, 64, "$.limits.max_devices"),
		SSDPDatagramBytes:         c.number(w.SSDPDatagramBytes, 8192, 1, 8192, "$.limits.ssdp_datagram_bytes"),
		SSDPMessages:              c.number(w.SSDPMessages, 8, 1, 8, "$.limits.ssdp_messages"),
		SSDPHeaders:               c.number(w.SSDPHeaders, 64, 1, 64, "$.limits.ssdp_headers"),
		SSDPLineBytes:             c.number(w.SSDPLineBytes, 1024, 1, 1024, "$.limits.ssdp_line_bytes"),
		PendingTotal:              c.number(w.PendingTotal, 1024, 1, 1024, "$.limits.pending_total"),
		PendingPerClient:          c.number(w.PendingPerClient, 16, 1, 16, "$.limits.pending_per_client"),
		ResponsePacketsPerRequest: c.number(w.ResponsePacketsPerRequest, 64, 1, 64, "$.limits.response_packets_per_request"),
		ResponseBytesPerRequest:   c.number(w.ResponseBytesPerRequest, 65536, 1, 65536, "$.limits.response_bytes_per_request"),
		DedupEntries:              c.number(w.DedupEntries, 4096, 1, 4096, "$.limits.dedup_entries"),
		SSDPQueue:                 c.number(w.SSDPQueue, 128, 1, 128, "$.limits.ssdp_queue"),
		WoLQueue:                  c.number(w.WoLQueue, 64, 1, 64, "$.limits.wol_queue"),
		SearchPerClient:           c.rate(w.SearchPerClient, 5, 10, "$.limits.search_per_client"),
		SearchGlobal:              c.rate(w.SearchGlobal, 50, 100, "$.limits.search_global"),
		ResponsesPerDevice:        c.rate(w.ResponsesPerDevice, 50, 100, "$.limits.responses_per_device"),
		ResponsesGlobal:           c.rate(w.ResponsesGlobal, 100, 200, "$.limits.responses_global"),
	}
}

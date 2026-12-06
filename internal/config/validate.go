package config

import (
	"net/netip"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

// Validate checks normalized values without changing cfg or consulting the host.
// Checks have a fixed order; all collection lengths are bounded before traversal.
func Validate(cfg Config) error {
	if cfg.SchemaVersion != 1 {
		return fail("version", "$.schema_version")
	}
	if err := validateLimits(cfg.Limits); err != nil {
		return err
	}
	if len(cfg.Devices) > cfg.Limits.MaxDevices {
		return fail("items", "$.devices")
	}
	// Wake keeps one protected ssdp_queue slot per concurrently admissible
	// sequence, min(wol_queue, devices); SSDP needs at least one more. An
	// SSDP+WoL plan that cannot hold both is rejected, never silently narrowed.
	if cfg.SSDP.Enabled && cfg.WoL.Enabled && cfg.Limits.SSDPQueue <= min(cfg.Limits.WoLQueue, len(cfg.Devices)) {
		return fail("relation", "$.limits.ssdp_queue")
	}
	if len(cfg.ClientSources) > 64 {
		return fail("items", "$.client_sources")
	}
	active := cfg.SSDP.Enabled || cfg.WoL.Enabled
	if cfg.Interfaces == nil {
		if active || len(cfg.Devices) > 0 || len(cfg.ClientSources) > 0 {
			return fail("required", "$.interfaces")
		}
	} else {
		if err := validateInterface(cfg.Interfaces.Client, "$.interfaces.client"); err != nil {
			return err
		}
		if err := validateInterface(cfg.Interfaces.Device, "$.interfaces.device"); err != nil {
			return err
		}
		if cfg.Interfaces.Client.Name == cfg.Interfaces.Device.Name || cfg.Interfaces.Client.Prefix.Overlaps(cfg.Interfaces.Device.Prefix) {
			return fail("overlap", "$.interfaces")
		}
	}
	if active && len(cfg.ClientSources) == 0 {
		return fail("required", "$.client_sources")
	}
	for i, p := range cfg.ClientSources {
		path := index("$.client_sources", i)
		if !prefixValid(p, 32) || p.Bits() < cfg.Interfaces.Client.Prefix.Bits() || !cfg.Interfaces.Client.Prefix.Contains(p.Addr()) {
			return fail("prefix", path)
		}
		for j := 0; j < i; j++ {
			if p.Overlaps(cfg.ClientSources[j]) {
				return fail("overlap", path)
			}
		}
	}
	for _, d := range []struct {
		v    Direction
		want Direction
		path string
	}{
		{cfg.Directions.Search, ClientToDevice, "$.directions.search"}, {cfg.Directions.Response, DeviceToClient, "$.directions.response"},
		{cfg.Directions.Notify, DeviceToClient, "$.directions.notify"}, {cfg.Directions.Wake, ClientToDevice, "$.directions.wake"},
	} {
		if d.v != "" && d.v != d.want {
			return fail("direction", d.path)
		}
	}
	s := cfg.SSDP
	if s.QueryPort == 0 {
		if s.Enabled {
			return fail("required", "$.ssdp.query_port")
		}
	} else if s.QueryPort < 1024 || s.QueryPort == 1900 || cfg.WoL.Enabled && s.QueryPort == cfg.WoL.Port {
		return fail("port", "$.ssdp.query_port")
	}
	for _, n := range []struct {
		v, min, max int
		path        string
	}{
		{s.MulticastTTL, 1, 2, "$.ssdp.multicast_ttl"}, {s.MXMaxSeconds, 1, 5, "$.ssdp.mx_max_seconds"},
		{cfg.WoL.SendCount, 1, 3, "$.wol.send_count"}, {cfg.WoL.RetryCount, 0, 0, "$.wol.retry_count"},
	} {
		if n.v < n.min || n.v > n.max {
			return fail("range", n.path)
		}
	}
	for _, d := range []struct {
		v        time.Duration
		min, max int
		path     string
	}{
		{s.PendingTTL, s.MXMaxSeconds*1000 + 1000, 10000, "$.ssdp.pending_ttl_ms"}, {s.DedupWindow, 1, 1000, "$.ssdp.dedup_window_ms"},
		{cfg.WoL.SendInterval, 1, 1000, "$.wol.send_interval_ms"}, {cfg.WoL.Cooldown, 2000, 60000, "$.wol.cooldown_ms"},
	} {
		if d.v < time.Duration(d.min)*time.Millisecond || d.v > time.Duration(d.max)*time.Millisecond || d.v%time.Millisecond != 0 {
			return fail("duration", d.path)
		}
	}
	if cfg.WoL.Port == 0 {
		if cfg.WoL.Enabled {
			return fail("required", "$.wol.port")
		}
	} else if cfg.WoL.Port != 9 {
		return fail("port", "$.wol.port")
	}
	if cfg.LoggingLevel != "debug" && cfg.LoggingLevel != "info" && cfg.LoggingLevel != "warn" && cfg.LoggingLevel != "error" {
		return fail("level", "$.logging.level")
	}
	if active && len(cfg.Devices) == 0 {
		return fail("required", "$.devices")
	}
	for i, dev := range cfg.Devices {
		path := index("$.devices", i)
		if !identifier(dev.ID, 64, false) {
			return fail("identifier", path+".id")
		}
		if !hostIn(dev.Address, cfg.Interfaces.Device.Prefix) || dev.Address == cfg.Interfaces.Device.Address {
			return fail("address", path+".address")
		}
		for j := 0; j < i; j++ {
			prev := cfg.Devices[j]
			if prev.ID == dev.ID || prev.Address == dev.Address {
				return fail("duplicate", path)
			}
		}
		if dev.SSDP != nil {
			if err := validateDeviceSSDP(dev.SSDP, dev.Address, path+".ssdp"); err != nil {
				return err
			}
			if s.Enabled && len(dev.SSDP.ST) > 0 && (cfg.Directions.Search == "" || cfg.Directions.Response == "") {
				return fail("required", "$.directions")
			}
			if s.Enabled && len(dev.SSDP.NT) > 0 && len(dev.SSDP.NTS) > 0 && cfg.Directions.Notify == "" {
				return fail("required", "$.directions.notify")
			}
		}
		if dev.WoL != nil {
			if _, err := wol.BuildStandard(dev.WoL.MAC); err != nil {
				return fail("mac", path+".wol.mac")
			}
			for j := 0; j < i; j++ {
				if prev := cfg.Devices[j].WoL; prev != nil && prev.MAC == dev.WoL.MAC {
					return fail("duplicate", path+".wol.mac")
				}
			}
			if cfg.WoL.Enabled && cfg.Directions.Wake == "" {
				return fail("required", "$.directions.wake")
			}
		}
	}
	return nil
}

func validateInterface(i Interface, path string) error {
	if !identifier(i.Name, 15, true) || i.Name == "." || i.Name == ".." {
		return fail("interface", path+".name")
	}
	if !prefixValid(i.Prefix, 30) {
		return fail("prefix", path+".prefix")
	}
	if !hostIn(i.Address, i.Prefix) {
		return fail("address", path+".address")
	}
	if !i.Broadcast.Is4() || i.Broadcast != broadcast(i.Prefix) || i.Broadcast == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return fail("broadcast", path+".broadcast")
	}
	return nil
}
func prefixValid(p netip.Prefix, max int) bool {
	return p.IsValid() && p.Addr().Is4() && p.Bits() >= 1 && p.Bits() <= max && p == p.Masked()
}
func usable(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsLinkLocalUnicast() {
		return false
	}
	b := a.As4()
	return b[0] != 0 && b[0] < 224
}
func hostIn(a netip.Addr, p netip.Prefix) bool {
	return usable(a) && p.Contains(a) && a != p.Addr() && a != broadcast(p)
}
func broadcast(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	for bit := p.Bits(); bit < 32; bit++ {
		b[bit/8] |= 1 << uint(7-bit%8)
	}
	return netip.AddrFrom4(b)
}
func identifier(s string, max int, dot bool) bool {
	if len(s) < 1 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || dot && c == '.') {
			return false
		}
	}
	return true
}
func validateList(values []string, max int, path string) error {
	if len(values) > max {
		return fail("items", path)
	}
	for i, s := range values {
		if len(s) < 1 || len(s) > 256 {
			return fail("text", index(path, i))
		}
		for j := 0; j < len(s); j++ {
			if s[j] < 0x21 || s[j] > 0x7e {
				return fail("text", index(path, i))
			}
		}
		for j := 0; j < i; j++ {
			if values[j] == s {
				return fail("duplicate", index(path, i))
			}
		}
	}
	return nil
}
func validateDeviceSSDP(s *DeviceSSDP, address netip.Addr, path string) error {
	if s.Profile != Strict && s.Profile != LGThinQ {
		return fail("profile", path+".profile")
	}
	if err := validateList(s.ST, 16, path+".st"); err != nil {
		return err
	}
	if err := validateList(s.NT, 16, path+".nt"); err != nil {
		return err
	}
	if err := validateList(s.NTS, 3, path+".nts"); err != nil {
		return err
	}
	needsLocation := len(s.ST) > 0
	for i, n := range s.NTS {
		if n != "ssdp:alive" && n != "ssdp:byebye" && n != "ssdp:update" {
			return fail("nts", index(path+".nts", i))
		}
		if len(s.NT) > 0 && n != "ssdp:byebye" {
			needsLocation = true
		}
	}
	loc := s.Location
	if loc == nil {
		if needsLocation {
			return fail("required", path+".location")
		}
		return nil
	}
	if len(loc.Hosts) != 1 || loc.Hosts[0] != address {
		return fail("host", path+".location.hosts")
	}
	if len(loc.Schemes) < 1 || len(loc.Schemes) > 2 {
		return fail("items", path+".location.schemes")
	}
	for i, s := range loc.Schemes {
		if s != "http" && s != "https" {
			return fail("scheme", path+".location.schemes")
		}
		for j := 0; j < i; j++ {
			if loc.Schemes[j] == s {
				return fail("duplicate", path+".location.schemes")
			}
		}
	}
	if len(loc.Ports) < 1 || len(loc.Ports) > 16 {
		return fail("items", path+".location.ports")
	}
	for i, p := range loc.Ports {
		if p == 0 {
			return fail("port", path+".location.ports")
		}
		for j := 0; j < i; j++ {
			if loc.Ports[j] == p {
				return fail("duplicate", path+".location.ports")
			}
		}
	}
	return nil
}

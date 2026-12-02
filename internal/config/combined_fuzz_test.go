package config

import (
	"reflect"
	"testing"
	"time"
)

// Joint valid configurations use an independent arithmetic construction, then
// explicit invalid combinations. Acceptance is not inferred by calling Validate.
func FuzzValidateCombined(f *testing.F) {
	base := example(f)
	for i := byte(0); i < 16; i++ {
		f.Add(i, uint64(i)*1001)
	}
	f.Add(byte(0), ^uint64(0))
	f.Fuzz(func(t *testing.T, selector byte, n uint64) {
		c := mustDecode(t, base)
		c.SSDP.Enabled = selector&1 != 0
		c.WoL.Enabled = selector&2 != 0
		c.SSDP.MXMaxSeconds = 1 + int(n%5)
		minimum := uint64(c.SSDP.MXMaxSeconds+1) * 1000
		c.SSDP.PendingTTL = time.Duration(minimum+n%(10001-minimum)) * time.Millisecond
		c.SSDP.QueryPort = uint16(1024 + n%64512)
		if c.SSDP.QueryPort == 1900 {
			c.SSDP.QueryPort++
		}
		c.WoL.SendCount = 1 + int(n%3)
		c.WoL.SendInterval = time.Duration(1+n%1000) * time.Millisecond
		c.WoL.Cooldown = time.Duration(2000+n%58001) * time.Millisecond
		c.Limits.PendingTotal = 1 + int(n%1024)
		c.Limits.PendingPerClient = 1 + int(n%uint64(min(16, c.Limits.PendingTotal)))
		per := 1 + int(n%5)
		c.Limits.SearchPerClient = Rate{per, per}
		c.Limits.SearchGlobal = Rate{per + int(n%46), per + int(n%96)}
		if selector&4 != 0 {
			c.Devices[0].SSDP.ST = nil
			c.Devices[0].SSDP.NT = nil
			c.Devices[0].SSDP.NTS = nil
			c.Devices[0].SSDP.Location = nil
			c.Devices[0].WoL = nil
			c.Directions = Directions{}
		}
		wantValid := true
		switch selector >> 3 {
		case 1:
			c.SSDP.PendingTTL = time.Duration(minimum-1) * time.Millisecond
			wantValid = false
		case 2:
			c.Limits.PendingPerClient = c.Limits.PendingTotal + 1
			wantValid = false
		case 3:
			c.WoL.RetryCount = 1
			wantValid = false
		default: // Includes positive paths with varied flags, rates and independent lists.
		}
		before := snapshot(c)
		err := Validate(c)
		again := Validate(c)
		if (err == nil) != wantValid || errorText(err) != errorText(again) || !reflect.DeepEqual(before, c) {
			t.Fatal("combined configuration oracle/ownership")
		}
		if err == nil {
			independentConfigInvariant(t, c)
		}
	})
}
func TestSnapshotPreservesEmptyCollections(t *testing.T) {
	c := mustDecode(t, example(t))
	c.Devices[0].SSDP.ST = []string{}
	copy := snapshot(c)
	if copy.Devices[0].SSDP.ST == nil || !reflect.DeepEqual(c, copy) {
		t.Fatal("nil/empty ownership oracle")
	}
	c.Devices[0].SSDP.ST = nil
	if snapshot(c).Devices[0].SSDP.ST != nil {
		t.Fatal("nil preservation")
	}
}

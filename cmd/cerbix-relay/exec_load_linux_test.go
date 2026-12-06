//go:build linux

package main

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestExecLoad is a short synthetic load measurement (M3.4), not a benchmark
// and not a throughput requirement. It runs the real executable in the
// disposable namespace and reports rates, counters, CPU, RSS, descriptors,
// Wake latency and shutdown latency as LOAD lines. Docker Desktop results do
// not predict Raspberry Pi behaviour. Gated by CERBIX_RELAY_LOADTEST=1.
func TestExecLoad(t *testing.T) {
	bin := execEnv(t)
	if os.Getenv("CERBIX_RELAY_LOADTEST") != "1" {
		t.Skip("set CERBIX_RELAY_LOADTEST=1")
	}
	duration := 10 * time.Second
	if v, err := time.ParseDuration(os.Getenv("CERBIX_RELAY_LOAD_DURATION")); err == nil {
		duration = v
	}
	interval := 25 * time.Millisecond // 40 Search/s over 40 sources
	if v, err := time.ParseDuration(os.Getenv("CERBIX_RELAY_LOAD_SEARCH_INTERVAL")); err == nil {
		interval = v
	}
	var edits []edit
	if v, err := strconv.Atoi(os.Getenv("CERBIX_RELAY_LOAD_PENDING_TOTAL")); err == nil {
		edits = append(edits, func(m map[string]any) {
			section(m, "limits")["pending_total"] = v
			section(m, "limits")["pending_per_client"] = min(v, 16)
		})
	}
	// Saturation scenarios: a tiny SSDP output budget, or a small registry.
	if os.Getenv("CERBIX_RELAY_LOAD_SSDP_BUDGET_MIN") == "1" {
		edits = append(edits, func(m map[string]any) {
			one := map[string]any{"per_second": 1, "burst": 1}
			section(m, "limits")["responses_global"] = one
			section(m, "limits")["responses_per_device"] = one
		})
	}
	if v, err := strconv.Atoi(os.Getenv("CERBIX_RELAY_LOAD_SSDP_QUEUE")); err == nil {
		edits = append(edits, func(m map[string]any) { section(m, "limits")["ssdp_queue"] = v })
	}
	burst := os.Getenv("CERBIX_RELAY_LOAD_NOBURST") != "1"
	t.Logf("LOAD config search_interval=%v pending_total=%q burst=%v ssdp_budget_min=%q ssdp_queue=%q", interval,
		os.Getenv("CERBIX_RELAY_LOAD_PENDING_TOTAL"), burst, os.Getenv("CERBIX_RELAY_LOAD_SSDP_BUDGET_MIN"), os.Getenv("CERBIX_RELAY_LOAD_SSDP_QUEUE"))
	cp, dp := openPeer(t, "client0p", "client0"), openPeer(t, "device0p", "device0")
	p := launch(t, bin, nil, "--config", writeConfig(t, edits...))
	p.ready(t)
	pid := p.cmd.Process.Pid
	cp.collect(20 * time.Millisecond)
	dp.collect(20 * time.Millisecond)
	// Quiescent descriptor baseline, before any load.
	base, err := quiescentFDs(pid)
	if err != nil {
		t.Fatal("baseline descriptors", err)
	}

	var stop, paused atomic.Bool
	halt := make(chan struct{})
	var wg sync.WaitGroup
	var searches, responsesIn, responsesOut, deviceSearches, wakeFrames, invalid, injectErr atomic.Uint64
	type wakeEvent struct {
		at  time.Time
		mac byte
	}
	var mu sync.Mutex
	var wakeIn, wakeOut []wakeEvent

	// Device side: answer every relayed Search once; record Wake frames.
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65536)
		for i := 0; !stop.Load(); {
			c, ok := dp.next(buf, time.Now().Add(50*time.Millisecond))
			if !ok {
				continue
			}
			switch c.dst {
			case group:
				deviceSearches.Add(1)
				i++
				if dp.send(devA, query, []byte(responseMsg(byte(i), goodLocation))) == nil {
					responsesIn.Add(1)
				}
			case deviceBC:
				wakeFrames.Add(1)
				mu.Lock()
				wakeOut = append(wakeOut, wakeEvent{c.at, c.payload[11]})
				mu.Unlock()
			}
		}
	}()
	// Client side: count relayed Responses.
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65536)
		for !stop.Load() {
			if c, ok := cp.next(buf, time.Now().Add(50*time.Millisecond)); ok && c.src == clientSSDP {
				responsesOut.Add(1)
			}
		}
	}()
	// Sustained valid Searches rotating over 40 sources.
	wg.Add(1)
	go func() {
		defer wg.Done()
		tk := time.NewTicker(interval)
		defer tk.Stop()
		for i := 0; !stop.Load(); i++ {
			select {
			case <-tk.C:
			case <-halt:
				return
			}
			if paused.Load() {
				continue
			}
			h := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i%40)}), 50000)
			if cp.send(h, group, searchWire(root)) != nil {
				injectErr.Add(1)
				continue
			}
			searches.Add(1)
		}
	}()
	// Concurrent Wake: alternate A and B every 1.5 s, so each device waits 3 s,
	// beyond its 2 s cooldown measured from its last actual send.
	wg.Add(1)
	go func() {
		defer wg.Done()
		macs := [2]string{macA, macB}
		for i := 0; !stop.Load(); i++ {
			at := time.Now()
			if paused.Load() {
				i--
			} else if cp.send(wakeHost, clientBC, standard(t, macs[i%2])) == nil {
				mu.Lock()
				wakeIn = append(wakeIn, wakeEvent{at, byte(0x10 + i%2)})
				mu.Unlock()
			}
			select {
			case <-time.After(1500 * time.Millisecond):
			case <-halt:
				return
			}
		}
	}()

	var samples []loadSample
	begin := time.Now()
	probe := func() {
		s, err := procSample(pid)
		if err != nil {
			return
		}
		s.at = time.Since(begin)
		samples = append(samples, s)
	}
	probe()
	burstDone := false
	var burstTook time.Duration
	for time.Since(begin) < duration {
		time.Sleep(250 * time.Millisecond)
		probe()
		if burst && !burstDone && time.Since(begin) > duration/2 {
			// Invalid and unauthorized burst, as fast as injection allows.
			bs := time.Now()
			pad := "X-PAD: " + strings.Repeat("p", 600) + "\r\n"
			over := []byte(strings.Replace(string(searchWire(root)), "\r\n\r\n", "\r\n"+pad+pad+"\r\n", 1))
			for i := 0; i < 3000; i++ {
				for _, err := range []error{
					cp.send(h50, group, []byte("M-SEARCH garbage\r\n\r\n")),
					cp.send(outsider, group, searchWire(root)),
					cp.send(h50, group, over),
					cp.send(wakeHost, clientBC, standard(t, macA)[:60]),
				} {
					if err == nil {
						invalid.Add(1)
					} else {
						injectErr.Add(1)
					}
				}
			}
			burstTook, burstDone = time.Since(bs), true
		}
	}
	elapsed := time.Since(begin)
	// Descriptor check at a quiescent point: injection paused, the relay
	// drained. probeOrigin opens and closes one transient socket per ingress
	// datagram, so a sample taken under traffic may include it; a stable
	// quiescent set equal to the baseline (same descriptors, same targets)
	// shows every transient descriptor was actually released.
	paused.Store(true)
	end, err := quiescentFDs(pid)
	if err != nil {
		t.Error("quiescent descriptors", err)
	} else if !slicesEqual(base, end) {
		t.Errorf("descriptors not released at quiescence:\nbase %v\nend  %v", base, end)
	}
	t.Logf("LOAD quiescent_fds %d->%d", len(base), len(end))
	paused.Store(false)
	time.Sleep(500 * time.Millisecond)       // shutdown is measured under load again
	code, took := p.stop(t, syscall.SIGTERM) // load generators still running
	stop.Store(true)
	close(halt)
	wg.Wait()
	c := orderly(t, p, code, took)

	// Wake latency: inject -> first frame and -> last of three frames.
	mu.Lock()
	var first, last []time.Duration
	for _, in := range wakeIn {
		var got []time.Time
		for _, o := range wakeOut {
			if o.mac == in.mac && !o.at.Before(in.at) && o.at.Sub(in.at) < 900*time.Millisecond {
				got = append(got, o.at)
			}
		}
		if len(got) > 0 {
			first = append(first, got[0].Sub(in.at))
		}
		if len(got) == 3 {
			last = append(last, got[2].Sub(in.at))
		}
	}
	mu.Unlock()

	lines := strings.Count(p.logs.String(), "\n")
	sec := elapsed.Seconds()
	t.Logf("LOAD duration=%v burst_datagrams=%d burst_took=%v inject_errors=%d", elapsed.Round(time.Millisecond), invalid.Load(), burstTook.Round(time.Millisecond), injectErr.Load())
	t.Logf("LOAD searches_in=%d (%.1f/s) device_searches_out=%d responses_in=%d client_responses_out=%d", searches.Load(), float64(searches.Load())/sec, deviceSearches.Load(), responsesIn.Load(), responsesOut.Load())
	t.Logf("LOAD wakes_in=%d wake_frames_out=%d first_frame_latency=%s three_frame_span=%s", len(wakeIn), wakeFrames.Load(), stats(first), stats(last))
	t.Logf("LOAD shutdown_under_load=%v exit=%d log_lines=%d counters=%+v", took.Round(time.Millisecond), code, lines, c)
	for _, s := range samples {
		t.Logf("LOAD sample t=%v cpu=%v rss_kb=%d hwm_kb=%d fds=%d threads=%d", s.at.Round(10*time.Millisecond), s.cpu, s.rss, s.hwm, s.fds, s.thread)
	}
	if len(samples) > 1 {
		a, b := samples[0], samples[len(samples)-1]
		// Samples under traffic may include a transient probe descriptor;
		// they are reported, and the leak check is the quiescent one above.
		t.Logf("LOAD cpu_total=%v cpu_share=%.1f%% rss_kb %d->%d hwm_kb=%d fds_under_load %d->%d", b.cpu, 100*b.cpu.Seconds()/b.at.Seconds(), a.rss, b.rss, b.hwm, a.fds, b.fds)
	}
	if m := wakeEndsRE.FindStringSubmatch(p.logs.String()); m != nil {
		t.Logf("LOAD wake_terminations %s", m[1])
	}
	if len(first) == 0 {
		t.Error("no Wake progressed under load")
	}
	if lines > 200 {
		t.Errorf("log not bounded: %d lines", lines)
	}
}

var wakeEndsRE = regexp.MustCompile(`"wake sequence terminations" (completed=\d+ deadline=\d+ output_budget=\d+ capacity=\d+ unknown_attempt=\d+ cancelled=\d+ fault=\d+)`)

// fdTargets lists pid's descriptors as "fd=target" (sorted): the same set
// means the same descriptors, not merely the same count.
func fdTargets(pid int) ([]string, error) {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	e, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, x := range e {
		l, err := os.Readlink(dir + "/" + x.Name())
		if err != nil {
			continue // closed between ReadDir and Readlink: transient
		}
		out = append(out, x.Name()+"="+l)
	}
	sort.Strings(out)
	return out, nil
}

// quiescentFDs waits (at most 5 s) until three consecutive reads 100 ms apart
// return the same descriptor set, and returns it.
func quiescentFDs(pid int) ([]string, error) {
	var last []string
	same := 0
	for i := 0; i < 50; i++ {
		cur, err := fdTargets(pid)
		if err != nil {
			return nil, err
		}
		if slicesEqual(cur, last) {
			if same++; same == 2 {
				return cur, nil
			}
		} else {
			same = 0
		}
		last = cur
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("descriptor set never stabilized: %v", last)
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func stats(d []time.Duration) string {
	if len(d) == 0 {
		return "n=0"
	}
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return fmt.Sprintf("n=%d min=%v p50=%v max=%v", len(s), s[0].Round(100*time.Microsecond), s[len(s)/2].Round(100*time.Microsecond), s[len(s)-1].Round(100*time.Microsecond))
}

// procSample reads CPU (utime+stime, USER_HZ assumed 100), VmRSS, VmHWM,
// descriptor and thread counts of pid.
type loadSample struct {
	at, cpu     time.Duration
	rss, hwm    int // kB
	fds, thread int
}

func procSample(pid int) (loadSample, error) {
	var s loadSample
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return s, err
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+2:]))
	ut, _ := strconv.Atoi(f[11])
	st, _ := strconv.Atoi(f[12])
	s.cpu = time.Duration(ut+st) * 10 * time.Millisecond
	b, err = os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return s, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		fs := strings.Fields(l)
		if len(fs) < 2 {
			continue
		}
		v, _ := strconv.Atoi(fs[1])
		switch fs[0] {
		case "VmRSS:":
			s.rss = v
		case "VmHWM:":
			s.hwm = v
		case "Threads:":
			s.thread = v
		}
	}
	e, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return s, err
	}
	s.fds = len(e)
	return s, nil
}

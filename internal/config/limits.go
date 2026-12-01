package config

func validateLimits(l Limits) error {
	for _, n := range []struct {
		value, max int
		path       string
	}{
		{l.MaxDevices, 64, "$.limits.max_devices"},
		{l.SSDPDatagramBytes, 8192, "$.limits.ssdp_datagram_bytes"},
		{l.SSDPMessages, 8, "$.limits.ssdp_messages"},
		{l.SSDPHeaders, 64, "$.limits.ssdp_headers"},
		{l.SSDPLineBytes, 1024, "$.limits.ssdp_line_bytes"},
		{l.PendingTotal, 1024, "$.limits.pending_total"},
		{l.PendingPerClient, 16, "$.limits.pending_per_client"},
		{l.ResponsePacketsPerRequest, 64, "$.limits.response_packets_per_request"},
		{l.ResponseBytesPerRequest, 65536, "$.limits.response_bytes_per_request"},
		{l.DedupEntries, 4096, "$.limits.dedup_entries"},
		{l.SSDPQueue, 128, "$.limits.ssdp_queue"},
		{l.WoLQueue, 64, "$.limits.wol_queue"},
		{l.SearchPerClient.PerSecond, 5, "$.limits.search_per_client.per_second"},
		{l.SearchPerClient.Burst, 10, "$.limits.search_per_client.burst"},
		{l.SearchGlobal.PerSecond, 50, "$.limits.search_global.per_second"},
		{l.SearchGlobal.Burst, 100, "$.limits.search_global.burst"},
		{l.ResponsesPerDevice.PerSecond, 50, "$.limits.responses_per_device.per_second"},
		{l.ResponsesPerDevice.Burst, 100, "$.limits.responses_per_device.burst"},
		{l.ResponsesGlobal.PerSecond, 100, "$.limits.responses_global.per_second"},
		{l.ResponsesGlobal.Burst, 200, "$.limits.responses_global.burst"},
	} {
		if n.value < 1 || n.value > n.max {
			return fail("range", n.path)
		}
	}
	for _, p := range []struct {
		small, big int
		path       string
	}{
		{l.SSDPLineBytes, l.SSDPDatagramBytes, "$.limits.ssdp_line_bytes"},
		{l.PendingPerClient, l.PendingTotal, "$.limits.pending_per_client"},
		{l.SSDPDatagramBytes, l.ResponseBytesPerRequest, "$.limits.response_bytes_per_request"},
		{l.SearchPerClient.PerSecond, l.SearchGlobal.PerSecond, "$.limits.search_per_client.per_second"},
		{l.SearchPerClient.Burst, l.SearchGlobal.Burst, "$.limits.search_per_client.burst"},
		{l.ResponsesPerDevice.PerSecond, l.ResponsesGlobal.PerSecond, "$.limits.responses_per_device.per_second"},
		{l.ResponsesPerDevice.Burst, l.ResponsesGlobal.Burst, "$.limits.responses_per_device.burst"},
	} {
		if p.small > p.big {
			return fail("relation", p.path)
		}
	}
	return nil
}

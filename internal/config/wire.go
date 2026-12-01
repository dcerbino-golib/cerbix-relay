package config

// Wire pointers distinguish omission from explicit zero, false, and empty text.
// Null is rejected before this representation is populated.
type wireConfig struct {
	SchemaVersion *int64          `json:"schema_version"`
	Interfaces    *wireInterfaces `json:"interfaces"`
	ClientSources []string        `json:"client_sources"`
	Directions    *wireDirections `json:"directions"`
	SSDP          *wireSSDP       `json:"ssdp"`
	WoL           *wireWoL        `json:"wol"`
	Limits        *wireLimits     `json:"limits"`
	Logging       *wireLogging    `json:"logging"`
	Devices       []wireDevice    `json:"devices"`
}
type wireInterfaces struct {
	Client *wireInterface `json:"client"`
	Device *wireInterface `json:"device"`
}
type wireInterface struct {
	Name      *string `json:"name"`
	Address   *string `json:"address"`
	Prefix    *string `json:"prefix"`
	Broadcast *string `json:"broadcast"`
}
type wireDirections struct {
	Search   *string `json:"search"`
	Response *string `json:"response"`
	Notify   *string `json:"notify"`
	Wake     *string `json:"wake"`
}
type wireSSDP struct {
	Enabled      *bool  `json:"enabled"`
	QueryPort    *int64 `json:"query_port"`
	MulticastTTL *int64 `json:"multicast_ttl"`
	MXMaxSeconds *int64 `json:"mx_max_seconds"`
	PendingTTL   *int64 `json:"pending_ttl_ms"`
	DedupWindow  *int64 `json:"dedup_window_ms"`
}
type wireWoL struct {
	Enabled      *bool  `json:"enabled"`
	Port         *int64 `json:"port"`
	SendCount    *int64 `json:"send_count"`
	SendInterval *int64 `json:"send_interval_ms"`
	Cooldown     *int64 `json:"cooldown_ms"`
	RetryCount   *int64 `json:"retry_count"`
}
type wireLogging struct {
	Level *string `json:"level"`
}
type wireDevice struct {
	ID      *string         `json:"id"`
	Address *string         `json:"address"`
	SSDP    *wireDeviceSSDP `json:"ssdp"`
	WoL     *wireDeviceWoL  `json:"wol"`
}
type wireDeviceSSDP struct {
	Profile  *string       `json:"profile"`
	ST       []string      `json:"st"`
	NT       []string      `json:"nt"`
	NTS      []string      `json:"nts"`
	Location *wireLocation `json:"location"`
}
type wireLocation struct {
	Hosts   []string `json:"hosts"`
	Schemes []string `json:"schemes"`
	Ports   []int64  `json:"ports"`
}
type wireDeviceWoL struct {
	MAC *string `json:"mac"`
}
type wireRate struct {
	PerSecond *int64 `json:"per_second"`
	Burst     *int64 `json:"burst"`
}
type wireLimits struct {
	MaxDevices                *int64    `json:"max_devices"`
	SSDPDatagramBytes         *int64    `json:"ssdp_datagram_bytes"`
	SSDPMessages              *int64    `json:"ssdp_messages"`
	SSDPHeaders               *int64    `json:"ssdp_headers"`
	SSDPLineBytes             *int64    `json:"ssdp_line_bytes"`
	PendingTotal              *int64    `json:"pending_total"`
	PendingPerClient          *int64    `json:"pending_per_client"`
	ResponsePacketsPerRequest *int64    `json:"response_packets_per_request"`
	ResponseBytesPerRequest   *int64    `json:"response_bytes_per_request"`
	DedupEntries              *int64    `json:"dedup_entries"`
	SSDPQueue                 *int64    `json:"ssdp_queue"`
	WoLQueue                  *int64    `json:"wol_queue"`
	SearchPerClient           *wireRate `json:"search_per_client"`
	SearchGlobal              *wireRate `json:"search_global"`
	ResponsesPerDevice        *wireRate `json:"responses_per_device"`
	ResponsesGlobal           *wireRate `json:"responses_global"`
}

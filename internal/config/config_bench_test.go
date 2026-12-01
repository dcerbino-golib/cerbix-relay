package config

import (
	"bytes"
	"testing"
)

var benchmarkConfig Config
var benchmarkError error

func BenchmarkDecode(b *testing.B) {
	valid := example(b)
	near := nearLimit(b)
	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"Valid", valid}, {"NearLimits", near}, {"InvalidJSON", []byte(`{"schema_version":`)},
		{"Duplicate", []byte(`{"schema_version":1,"schema_version":1}`)},
		{"Oversize", bytes.Repeat([]byte(" "), MaxBytes+1)},
		{"Oversize1MiB", bytes.Repeat([]byte(" "), 1<<20)},
	} {
		b.Run(tt.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				benchmarkConfig, benchmarkError = Decode(bytes.NewReader(tt.data))
			}
		})
	}
}

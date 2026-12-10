package relay

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/service"
)

func TestIngressDiagnosticLabelsBounded(t *testing.T) {
	var b bytes.Buffer
	log := slog.New(slog.NewTextHandler(&b, nil))
	var s stats
	for _, code := range []service.Code{service.ParseDenied, service.SemanticDenied, service.PolicyDenied, service.CorrelationDenied, service.RateDenied, service.EgressDenied, service.MetadataDenied} {
		b.Reset()
		for i := 0; i < 1000; i++ {
			s.deny(log, policy.QueryIngress, service.Error{Code: code})
		}
		label := "reason=" + `"` + (service.Error{Code: code}).Error() + `"`
		if strings.Count(b.String(), "service denied ingress") != 10 || strings.Count(b.String(), label) != 10 || !strings.Contains(b.String(), "role=query") {
			t.Fatalf("closed stage or log bound: %s", b.String())
		}
		if s.denied[policy.QueryIngress][code] != 1000 {
			t.Fatal("counter collision")
		}
	}
}

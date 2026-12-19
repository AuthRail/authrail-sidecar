package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	collectortrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
)

func TestTelemetryExportsRedactedSpanWithRemoteParent(t *testing.T) {
	traceBodies := make(chan []byte, 2)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/traces" {
			body, _ := io.ReadAll(r.Body)
			traceBodies <- body
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()
	telemetry, err := NewTelemetry(context.Background(), collector.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer telemetry.Shutdown(context.Background())
	handler := telemetry.WrapHTTP("evaluate", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/evaluate?secret=must-not-export", nil)
	request.Header.Set("traceparent", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
	request.Header.Set("Authorization", "Bearer must-not-export")
	handler.ServeHTTP(httptest.NewRecorder(), request)
	select {
	case body := <-traceBodies:
		var export collectortrace.ExportTraceServiceRequest
		if err := proto.Unmarshal(body, &export); err != nil {
			t.Fatal(err)
		}
		spans := export.ResourceSpans[0].ScopeSpans[0].Spans
		if len(spans) != 1 || string(spans[0].TraceId) != string([]byte{
			0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
			0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}) ||
			string(spans[0].ParentSpanId) != string([]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}) {
			t.Fatalf("remote trace context was not preserved: %+v", spans)
		}
		if containsBytes(body, []byte("must-not-export")) {
			t.Fatal("request credentials or URL leaked into telemetry")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("span was not exported")
	}
}

func TestTelemetryCollectorFailureDoesNotDelayHandler(t *testing.T) {
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/traces" {
			time.Sleep(800 * time.Millisecond)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer collector.Close()
	telemetry, err := NewTelemetry(context.Background(), collector.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer telemetry.Shutdown(context.Background())
	handler := telemetry.WrapHTTP("evaluate", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	started := time.Now()
	for i := 0; i < telemetryQueueSize+64; i++ {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/evaluate", nil))
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("collector blocked decisions for %v", elapsed)
	}
	deadline := time.After(3 * time.Second)
	for telemetry.Failures() == 0 {
		select {
		case <-deadline:
			t.Fatal("bounded queue did not expose dropped telemetry")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func containsBytes(haystack, needle []byte) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if string(haystack[i:i+len(needle)]) == string(needle) {
			return true
		}
	}
	return false
}

func TestHostedSignalExportAndShutdown(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment.name=staging")
	traces, metrics := make(chan []byte, 8), make(chan []byte, 8)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte("must-not-export")) {
			t.Error("untrusted request material in export")
		}
		switch r.URL.Path {
		case "/v1/traces":
			traces <- body
		case "/v1/metrics":
			metrics <- body
		default:
			t.Errorf("unexpected export path %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	tel, err := NewHostedTelemetry(ctx, collector.URL, "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	handler := tel.WrapHTTP("hosted", NewHostedEvaluator(tel).Handler())
	input := hostedRequest{HostedBinding: HostedBinding{organisationID, deploymentID, bundleID, 1, strings.Repeat("f", 64)},
		ActionKey: "must-not-export", ExecutorPublicKeys: []string{"must-not-export"}, TrustedPins: []string{"must-not-export"}}
	body, _ := json.Marshal(input)
	for i := 0; i < 65; i++ {
		req := httptest.NewRequest("POST", "/evaluate?must-not-export", bytes.NewReader(body))
		req.Header.Set("traceparent", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
		req.Header.Set("tracestate", "secret=must-not-export")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("expected cache miss, got %d", rec.Code)
		}
	}
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/health/live", nil))
	tel.RecordDecision(ctx, Evaluation{Mode: "enforce", Outcome: "must-not-export", Coverage: "unavailable"}, "tool_call")
	if err := tel.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	count := 0
	for len(traces) > 0 {
		var export collectortrace.ExportTraceServiceRequest
		if err := proto.Unmarshal(<-traces, &export); err != nil {
			t.Fatal(err)
		}
		for _, group := range export.ResourceSpans {
			for _, scope := range group.ScopeSpans {
				for _, span := range scope.Spans {
					count++
					if span.Name != "sidecar.hosted.evaluate" || span.TraceState != "" || len(span.ParentSpanId) != 8 {
						t.Fatalf("unexpected hosted span %v", span)
					}
				}
			}
		}
	}
	if count != 65 {
		t.Fatalf("got %d evaluation spans, want 65", count)
	}
	if len(metrics) == 0 {
		t.Fatal("shutdown did not flush metrics")
	}
	var export collectormetrics.ExportMetricsServiceRequest
	if err := proto.Unmarshal(<-metrics, &export); err != nil {
		t.Fatal(err)
	}
	group := export.ResourceMetrics[0]
	res := map[string]string{}
	for _, attr := range group.Resource.Attributes {
		res[attr.Key] = attr.Value.GetStringValue()
	}
	if res["service.name"] != "authrail-hosted-sidecar" || res["service.version"] != "1.2.3" || res["deployment.environment.name"] != "staging" || res["service.instance.id"] == "" {
		t.Fatalf("missing resource identities: %v", res)
	}
	seen := map[string]bool{}
	for _, scope := range group.ScopeMetrics {
		for _, m := range scope.Metrics {
			seen[m.Name] = true
			switch m.Name {
			case "authrail.sidecar.duration":
				if m.Unit != "ms" || m.GetHistogram().DataPoints[0].Count != 65 {
					t.Fatal("unexpected latency count")
				}
			case "authrail.sidecar.configuration.lookups", "authrail.sidecar.requests":
				if m.GetSum().DataPoints[0].GetAsInt() != 65 {
					t.Fatalf("wrong count for %s", m.Name)
				}
			case "authrail.sidecar.decisions":
				if !strings.Contains(m.String(), "unavailable") || !strings.Contains(m.String(), "tool_call") {
					t.Fatal("missing decision attributes")
				}
			}
		}
	}
	for _, name := range []string{"requests", "configuration.lookups", "duration", "decisions", "active", "telemetry.failures"} {
		if !seen["authrail.sidecar."+name] {
			t.Errorf("missing metric %s", name)
		}
	}
}

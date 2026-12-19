package sidecar

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const telemetryQueueSize = 256

// Telemetry is process-local diagnostics. It is never Action or receipt truth.
type Telemetry struct {
	logs          *RuntimeLogs
	tracer        trace.Tracer
	checks        metric.Int64Counter
	requests      metric.Int64Counter
	duration      metric.Float64Histogram
	active        metric.Int64UpDownCounter
	cache         metric.Int64Counter
	traceProvider *sdktrace.TracerProvider
	meterProvider *sdkmetric.MeterProvider
	processor     *boundedSpanProcessor
	failures      atomic.Uint64
}

// NewTelemetry enables optional OTLP/HTTP export to a customer-operated Collector.
// An empty endpoint leaves the sidecar fully functional without telemetry.
func NewTelemetry(ctx context.Context, endpoint string) (*Telemetry, error) {
	return newTelemetry(ctx, endpoint, "authrail-sidecar", "")
}

// NewHostedTelemetry keeps the hosted evaluator distinct from its API and worker.
func NewHostedTelemetry(ctx context.Context, endpoint, version string) (*Telemetry, error) {
	return newTelemetry(ctx, endpoint, "authrail-hosted-sidecar", version)
}

func newTelemetry(ctx context.Context, endpoint, name, version string) (*Telemetry, error) {
	t := &Telemetry{}
	if endpoint == "" {
		return t, nil
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" ||
		parsed.Fragment != "" || parsed.Path != "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, errors.New("AUTHRAIL_OTLP_ENDPOINT must be an HTTP(S) Collector base URL")
	}
	base := strings.TrimRight(endpoint, "/")
	traceExporter, err := otlptracehttp.New(ctx,
		otlptracehttp.WithEndpointURL(base+"/v1/traces"),
		otlptracehttp.WithTimeout(500*time.Millisecond),
		otlptracehttp.WithRetry(otlptracehttp.RetryConfig{Enabled: false}))
	if err != nil {
		return nil, errors.New("sidecar trace exporter could not initialize")
	}
	metricExporter, err := otlpmetrichttp.New(ctx,
		otlpmetrichttp.WithEndpointURL(base+"/v1/metrics"),
		otlpmetrichttp.WithTimeout(500*time.Millisecond),
		otlpmetrichttp.WithRetry(otlpmetrichttp.RetryConfig{Enabled: false}))
	if err != nil {
		_ = traceExporter.Shutdown(ctx)
		return nil, errors.New("sidecar metric exporter could not initialize")
	}
	if configured := os.Getenv("OTEL_SERVICE_NAME"); configured != "" {
		name = configured
	}
	attrs := []attribute.KeyValue{attribute.String("service.name", name)}
	if version != "" {
		attrs = append(attrs, attribute.String("service.version", version))
	}
	res, err := resource.New(ctx, resource.WithService(), resource.WithTelemetrySDK(), resource.WithFromEnv(), resource.WithAttributes(attrs...))
	if err != nil {
		res = resource.NewWithAttributes("", attrs...)
		t.failures.Add(1)
	}
	t.processor = newBoundedSpanProcessor(traceExporter, &t.failures)
	t.traceProvider = sdktrace.NewTracerProvider(sdktrace.WithResource(res), sdktrace.WithSpanProcessor(t.processor))
	t.meterProvider = sdkmetric.NewMeterProvider(sdkmetric.WithResource(res), sdkmetric.WithReader(
		sdkmetric.NewPeriodicReader(&countingMetricExporter{Exporter: metricExporter,
			failures: &t.failures}, sdkmetric.WithInterval(10*time.Second),
			sdkmetric.WithTimeout(500*time.Millisecond))))
	t.tracer = t.traceProvider.Tracer("authrail-sidecar")
	meter := t.meterProvider.Meter("authrail-sidecar")
	t.requests, err = meter.Int64Counter("authrail.sidecar.requests")
	if err == nil {
		t.checks, err = meter.Int64Counter("authrail.sidecar.decisions")
	}
	if err == nil {
		t.duration, err = meter.Float64Histogram("authrail.sidecar.duration", metric.WithUnit("ms"))
	}
	if err == nil {
		t.active, err = meter.Int64UpDownCounter("authrail.sidecar.active")
	}
	if err == nil {
		t.cache, err = meter.Int64Counter("authrail.sidecar.configuration.lookups")
	}
	if err == nil {
		_, err = meter.Int64ObservableCounter("authrail.sidecar.telemetry.failures", metric.WithInt64Callback(func(_ context.Context, observer metric.Int64Observer) error {
			observer.Observe(int64(t.Failures()))
			return nil
		}))
	}
	if err != nil {
		_ = t.Shutdown(ctx)
		return nil, errors.New("sidecar telemetry instruments could not initialize")
	}
	otel.SetTextMapPropagator(propagation.TraceContext{})
	return t, nil
}

// WithRuntimeLogs attaches process output before serving requests. Logs do not
// require an OTLP exporter and never alter an authorization response.
func (t *Telemetry) WithRuntimeLogs(logs *RuntimeLogs) *Telemetry {
	t.logs = logs
	return t
}

// WrapHTTP records only the fixed route and response class, never request content.
func (t *Telemetry) WrapHTTP(route string, next http.Handler) http.Handler {
	if t.tracer == nil && t.logs == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		ctx := r.Context()
		operation := route
		if route == "hosted" {
			switch r.URL.Path {
			case "/health/live":
				next.ServeHTTP(w, r)
				return
			case "/evaluate":
				operation = "hosted.evaluate"
			case "/cache/bindings":
				operation = "hosted.bindings"
			case "/cache/invalidate":
				operation = "hosted.invalidate"
			default:
				operation = "hosted.other"
			}
		}
		if parent, valid := requestTraceparent(r); valid && parent != "" {
			ctx = propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{"traceparent": parent})
		}
		var span trace.Span
		if t.tracer != nil {
			ctx, span = t.tracer.Start(ctx, "sidecar."+operation, trace.WithSpanKind(trace.SpanKindServer),
				trace.WithAttributes(attribute.String("authrail.route", operation)))
			inFlight := metric.WithAttributes(attribute.String("route", operation))
			t.active.Add(ctx, 1, inFlight)
			defer t.active.Add(ctx, -1, inFlight)
			defer span.End()
		}
		wrapped := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(wrapped, r.WithContext(ctx))
		statusClass := "2xx"
		if wrapped.status >= 500 {
			statusClass = "5xx"
			if span != nil {
				span.SetStatus(codes.Error, "server_error")
			}
		} else if wrapped.status >= 400 {
			statusClass = "4xx"
		} else if wrapped.status >= 300 {
			statusClass = "3xx"
		}
		if t.requests != nil {
			labels := metric.WithAttributes(attribute.String("route", operation), attribute.String("status_class", statusClass),
				attribute.Int("http.response.status_code", wrapped.status))
			t.requests.Add(ctx, 1, labels)
			t.duration.Record(ctx, float64(time.Since(started))/float64(time.Millisecond), labels)
		}
		if span != nil {
			span.SetAttributes(attribute.Int("http.response.status_code", wrapped.status))
		}
		t.logs.emit(runtimeLogEvent{Event: "request_completed", Operation: logChoice(route,
			"evaluate", "guard_requirements", "data_requirements", "integration_operations", "approval_claim", "approval_recover", "approval_status", "observed_execution_receipt", "execution_receipt", "model_invoke", "model_stream"),
			Status: wrapped.status, DurationMS: time.Since(started).Milliseconds()})
	})
}

// RecordDecision uses enumerated output only; identifiers and payloads stay local.
func (t *Telemetry) RecordDecision(ctx context.Context, evaluation Evaluation, phase ...string) {
	p := ""
	if len(phase) > 0 {
		p = phase[0]
	}
	if t.logs != nil {
		t.logs.decision(evaluation, p)
	}
	if t.checks == nil {
		return
	}
	decision := evaluation.Outcome
	switch decision {
	case "allow", "deny", "approval_required", "additional_context_required":
	default:
		decision = "other"
	}
	coverage := evaluation.Coverage
	switch coverage {
	case "evaluated", "uncovered", "unavailable":
	default:
		coverage = "other"
	}
	labels := []attribute.KeyValue{attribute.String("outcome", decision), attribute.String("coverage", coverage),
		attribute.String("phase", logChoice(p, "tool_call", "tool_result")),
		attribute.String("mode", logChoice(evaluation.Mode, "observe", "enforce"))}
	t.checks.Add(ctx, 1, metric.WithAttributes(labels...))
	trace.SpanFromContext(ctx).SetAttributes(labels...)
}

// Run records a fixed background operation without affecting its result.
func (t *Telemetry) Run(ctx context.Context, operation string,
	fn func(context.Context) error) error {
	if t.tracer == nil {
		return fn(ctx)
	}
	started := time.Now()
	ctx, span := t.tracer.Start(ctx, "sidecar."+operation)
	err := fn(ctx)
	status := "success"
	if err != nil {
		status = "error"
		span.SetStatus(codes.Error, "operation_failed")
	}
	labels := metric.WithAttributes(attribute.String("route", operation), attribute.String("status_class", status))
	t.requests.Add(ctx, 1, labels)
	t.duration.Record(ctx, float64(time.Since(started))/float64(time.Millisecond), labels)
	span.End()
	return err
}

// Failures is a local diagnostic count, not proof of collector retention.
func (t *Telemetry) Failures() uint64 { return t.failures.Load() }

// Shutdown gives queued telemetry a short best-effort flush.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	if t.traceProvider == nil {
		return nil
	}
	traceDone := make(chan error, 1)
	go func() { traceDone <- t.traceProvider.Shutdown(ctx) }()
	metricErr := t.meterProvider.Shutdown(ctx)
	return errors.Join(<-traceDone, metricErr)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

type countingMetricExporter struct {
	sdkmetric.Exporter
	failures *atomic.Uint64
}

func (e *countingMetricExporter) Export(ctx context.Context, data *metricdata.ResourceMetrics) error {
	err := e.Exporter.Export(ctx, data)
	if err != nil {
		e.failures.Add(1)
	}
	return err
}

// The queue drops excess spans instead of delaying a protected operation.
type boundedSpanProcessor struct {
	exporter sdktrace.SpanExporter
	queue    chan sdktrace.ReadOnlySpan
	flush    chan chan struct{}
	stop     chan struct{}
	done     chan struct{}
	once     sync.Once
	failures *atomic.Uint64
}

func newBoundedSpanProcessor(exporter sdktrace.SpanExporter, failures *atomic.Uint64) *boundedSpanProcessor {
	p := &boundedSpanProcessor{exporter: exporter, queue: make(chan sdktrace.ReadOnlySpan,
		telemetryQueueSize), flush: make(chan chan struct{}), stop: make(chan struct{}),
		done: make(chan struct{}), failures: failures}
	go p.run()
	return p
}

func (p *boundedSpanProcessor) OnStart(context.Context, sdktrace.ReadWriteSpan) {}

func (p *boundedSpanProcessor) OnEnd(span sdktrace.ReadOnlySpan) {
	select {
	case p.queue <- span:
	default:
		p.failures.Add(1)
	}
}

func (p *boundedSpanProcessor) run() {
	defer close(p.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	batch := make([]sdktrace.ReadOnlySpan, 0, 32)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		if p.exporter.ExportSpans(ctx, batch) != nil {
			p.failures.Add(uint64(len(batch)))
		}
		cancel()
		batch = batch[:0]
	}
	for {
		select {
		case span := <-p.queue:
			batch = append(batch, span)
			if len(batch) == cap(batch) {
				flush()
			}
		case <-ticker.C:
			flush()
		case done := <-p.flush:
			for len(p.queue) > 0 {
				batch = append(batch, <-p.queue)
				if len(batch) == cap(batch) {
					flush()
				}
			}
			flush()
			close(done)
		case <-p.stop:
			for len(batch) < cap(batch) {
				select {
				case span := <-p.queue:
					batch = append(batch, span)
				default:
					flush()
					return
				}
			}
			flush()
			p.failures.Add(uint64(len(p.queue)))
			return
		}
	}
}

func (p *boundedSpanProcessor) Shutdown(ctx context.Context) error {
	// Drain more than one batch when the collector is responsive.
	_ = p.ForceFlush(ctx)
	p.once.Do(func() { close(p.stop) })
	select {
	case <-p.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return p.exporter.Shutdown(ctx)
}

func (p *boundedSpanProcessor) ForceFlush(ctx context.Context) error {
	done := make(chan struct{})
	select {
	case p.flush <- done:
	case <-p.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *Telemetry) recordLookup(ctx context.Context, outcome string) {
	label := attribute.String("configuration.result", outcome)
	t.cache.Add(ctx, 1, metric.WithAttributes(label))
	trace.SpanFromContext(ctx).SetAttributes(label)
}

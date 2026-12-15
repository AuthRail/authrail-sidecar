package sidecar

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestModelStreamUsesExistingDeploymentCredential(t *testing.T) {
	const input = `{"name":"payout-review","input":"Check the summary"}`
	const delta = `{"type":"delta","text":"Read"}` + "\n"
	const done = `{"type":"done","id":"usage-id"}` + "\n"

	upstreamRequests := atomic.Int32{}
	continueStream := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamRequests.Add(1)
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/runtime/deployment/models/stream" ||
			r.Header.Get("Authorization") != "Bearer deployment-secret" ||
			r.Header.Get("X-Deployment-Id") != "" {
			t.Error("unexpected model request identity or route")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != input {
			t.Error("model request did not preserve its configured name and input")
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, delta)
		_ = http.NewResponseController(w).Flush()
		select {
		case <-continueStream:
			_, _ = io.WriteString(w, done)
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()

	syncer := &Synchronizer{options: Options{
		ControlPlaneURL: upstream.URL,
		Token:           "deployment-secret",
		Client:          upstream.Client(),
	}}
	logs := NewRuntimeLogs(io.Discard)
	telemetry, _ := NewTelemetry(context.Background(), "")
	telemetry.WithRuntimeLogs(logs)
	defer logs.Shutdown(context.Background())
	handler := telemetry.WrapHTTP("model_stream", ModelHandler(syncer, "adapter-secret", true))

	noToken := httptest.NewRequest(http.MethodPost, "/models/stream", strings.NewReader(input))
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, noToken)
	if denied.Code != http.StatusUnauthorized || upstreamRequests.Load() != 0 {
		t.Fatal("unauthenticated model request reached the control plane")
	}

	sidecarServer := httptest.NewServer(handler)
	defer sidecarServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		sidecarServer.URL+"/models/stream?destination=caller-attempt", strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer adapter-secret")
	request.Header.Set("X-Deployment-Id", "caller-attempt")
	response, err := sidecarServer.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("unexpected model status %d", response.StatusCode)
	}
	stream := bufio.NewReader(response.Body)
	line, err := stream.ReadString('\n')
	if err != nil || line != delta {
		t.Fatalf("stream did not release the delta while invocation was active: %q %v", line, err)
	}
	continueStream <- struct{}{}
	line, err = stream.ReadString('\n')
	if err != nil || line != done || upstreamRequests.Load() != 1 {
		t.Fatalf("missing terminal event or generated a duplicate request: %q %v", line, err)
	}
}

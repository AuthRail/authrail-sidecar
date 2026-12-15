package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

// ModelHandler uses the sidecar's existing deployment credential and fixed control
// plane route. Only the configured name and input go to the model endpoint.
func ModelHandler(syncer *Synchronizer, adapterToken string, stream bool) http.Handler {
	path := "/runtime/deployment/models/invoke"
	contentType := "application/json"
	if stream {
		path = "/runtime/deployment/models/stream"
		contentType = "application/x-ndjson"
	}
	client := *syncer.options.Client
	client.Timeout = 65 * time.Second
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		authorization := r.Header.Values("Authorization")
		if adapterToken == "" || len(authorization) != 1 ||
			subtle.ConstantTimeCompare([]byte(authorization[0]), []byte("Bearer "+adapterToken)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		defer r.Body.Close()
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512*1024))
		if err != nil {
			var sizeError *http.MaxBytesError
			if errors.As(err, &sizeError) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 65*time.Second)
		defer cancel()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost,
			strings.TrimRight(syncer.options.ControlPlaneURL, "/")+path, bytes.NewReader(body))
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		request.Header.Set("Authorization", "Bearer "+syncer.options.Token)
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			switch response.StatusCode {
			case http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound,
				http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable:
				if response.StatusCode == http.StatusTooManyRequests {
					w.Header().Set("Retry-After", response.Header.Get("Retry-After"))
				}
				w.WriteHeader(response.StatusCode)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			return
		}
		mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if err != nil || mediaType != contentType {
			w.WriteHeader(http.StatusBadGateway)
			return
		}

		w.Header().Set("Content-Type", contentType)
		if !stream {
			const maxResponseBytes = 1024 * 1024
			result, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
			if err != nil || len(result) > maxResponseBytes {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = w.Write(result)
			return
		}

		w.Header().Set("X-Accel-Buffering", "no")
		controller := http.NewResponseController(w)
		w.WriteHeader(http.StatusOK)
		if controller.Flush() != nil {
			return
		}
		reader := bufio.NewReader(io.LimitReader(response.Body, 8*1024*1024))
		for {
			line, err := reader.ReadSlice('\n')
			switch {
			case err == nil:
				if _, err = w.Write(line); err != nil || controller.Flush() != nil {
					return
				}
			case errors.Is(err, bufio.ErrBufferFull):
				if _, err = w.Write(line); err != nil {
					return
				}
			default:
				return
			}
		}
	})
}

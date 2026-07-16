// SPDX-License-Identifier: MIT

package daemon

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/transport/hysteria"
)

func TestMetricsServerOnlyExposesBoundedMetricsEndpoint(t *testing.T) {
	server, err := PrepareMetricsServer("127.0.0.1:0", hysteria.NewMetrics(), nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	baseURL := "http://" + server.Addr().String()
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "hysteriaguard_auth_failures_total") {
		t.Fatalf("metrics response status=%d body=%q", response.StatusCode, body)
	}
	request, _ := http.NewRequest(http.MethodPost, baseURL+"/metrics", nil)
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d", response.StatusCode)
	}
	response, err = client.Get(baseURL + "/debug")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown endpoint status = %d", response.StatusCode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(ctx); err != nil {
		t.Fatalf("second close = %v", err)
	}
}

func TestLimitedListenerCloseUnblocksFullPermitAcquire(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := newLimitedListener(base, 2)
	var clients, servers []net.Conn
	for range 2 {
		client, err := net.Dial("tcp", base.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		server, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, client)
		servers = append(servers, server)
	}
	acceptResult := make(chan error, 1)
	go func() {
		_, err := listener.Accept()
		acceptResult <- err
	}()
	select {
	case err := <-acceptResult:
		t.Fatalf("full listener Accept returned early: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-acceptResult:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked Accept error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock full permit acquisition")
	}
	for _, connection := range servers {
		connection.Close()
	}
	for _, connection := range clients {
		connection.Close()
	}
}

func TestPrepareMetricsServerReturnsListenerCleanupFailure(t *testing.T) {
	listenFailure := errors.New("injected listen failure")
	cleanupFailure := errors.New("injected listener cleanup failure")
	server, err := PrepareMetricsServer("127.0.0.1:9090", hysteria.NewMetrics(), func(string, string) (net.Listener, error) {
		return errorListener{err: cleanupFailure}, listenFailure
	})
	if server != nil || !errors.Is(err, listenFailure) || !errors.Is(err, cleanupFailure) || !errors.Is(err, ErrResourceCleanupFailed) {
		t.Fatalf("server=%v error=%v", server, err)
	}
}

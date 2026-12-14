package server

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/it-atelier-gn/desktop-secrets/internal/client"
	"github.com/it-atelier-gn/desktop-secrets/internal/shm"
)

func startTestDaemon(t *testing.T, app *AppState) *shm.DaemonState {
	t.Helper()
	ds, err := NewDaemonServer(app, "test-token-1234")
	if err != nil {
		t.Fatalf("NewDaemonServer: %v", err)
	}
	go func() { _ = ds.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ds.Shutdown(ctx)
	})
	return &shm.DaemonState{Endpoint: ds.Endpoint, Token: "test-token-1234"}
}

func TestClientRefreshResolvesAgain(t *testing.T) {
	usr := &countingUser{cache: map[string]string{"A": "stale"}, answers: []string{"fresh"}}
	st := startTestDaemon(t, newTestApp(nil, usr, nil, nil, nil, nil, nil))
	ctx := context.Background()

	out, warnings, err := client.RefreshViaDaemon(ctx, st, []byte("X=user(A)"))
	if err != nil || warnings != 0 || string(out) != "X=fresh" {
		t.Fatalf("got %q %d %v", out, warnings, err)
	}
}

func TestClientRefreshInvalidReferenceWarns(t *testing.T) {
	st := startTestDaemon(t, newTestApp(nil, nil, nil, nil, nil, nil, nil))
	_, warnings, err := client.RefreshViaDaemon(context.Background(), st, []byte("X=user()"))
	if err != nil || warnings != 1 {
		t.Fatalf("got warnings=%d err=%v", warnings, err)
	}
}

func TestClientForgetResults(t *testing.T) {
	usr := &countingUser{cache: map[string]string{"A": "a"}}
	st := startTestDaemon(t, newTestApp(nil, usr, nil, nil, nil, nil, nil))
	ctx := context.Background()

	if err := client.ForgetViaDaemon(ctx, st, []byte("X=user(A)\nY=user(B)")); err != nil {
		t.Fatalf("forget: %v", err)
	}
	if _, ok := usr.cache["A"]; ok {
		t.Fatal("A still cached")
	}

	var inv *client.InvalidReferenceError
	if err := client.ForgetViaDaemon(ctx, st, []byte("X=plain")); !errors.As(err, &inv) {
		t.Fatalf("got %v, want InvalidReferenceError", err)
	}
}

func TestClientForgetOnOutdatedDaemon(t *testing.T) {
	ds, err := NewDaemonServer(&AppState{}, "test-token-1234")
	if err != nil {
		t.Fatalf("NewDaemonServer: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/render", ds.auth(ds.handleRender))
	ds.srv.Handler = mux
	go func() { _ = ds.Serve() }()
	t.Cleanup(func() { _ = ds.Shutdown(context.Background()) })

	st := &shm.DaemonState{Endpoint: ds.Endpoint, Token: "test-token-1234"}
	if err := client.ForgetViaDaemon(context.Background(), st, []byte("X=user(A)")); !errors.Is(err, client.ErrDaemonOutdated) {
		t.Fatalf("got %v, want ErrDaemonOutdated", err)
	}
}

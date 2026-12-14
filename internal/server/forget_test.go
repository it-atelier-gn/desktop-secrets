package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

type countingUser struct {
	fakeUserResolver
	cache   map[string]string
	answers []string
	evicted []string
}

func (c *countingUser) ResolvePassword(_ context.Context, title string, _ time.Duration) (string, error) {
	if v, ok := c.cache[title]; ok {
		return v, nil
	}
	v := c.answers[0]
	c.answers = c.answers[1:]
	c.cache[title] = v
	return v, nil
}

func (c *countingUser) Evict(title string) {
	c.evicted = append(c.evicted, title)
	delete(c.cache, title)
}

func (c *countingUser) HasCached(title string) bool {
	_, ok := c.cache[title]
	return ok
}

type evictRecorder struct {
	keys []string
}

func (r *evictRecorder) Evict(key string) { r.keys = append(r.keys, key) }

type recAWS struct {
	fakeAWSResolver
	rec *evictRecorder
}

func (a *recAWS) Evict(k string) { a.rec.Evict(k) }

type recAzure struct {
	fakeAzureResolver
	rec *evictRecorder
}

func (a *recAzure) Evict(k string) { a.rec.Evict(k) }

type recKP struct {
	fakeKPResolver
	rec *evictRecorder
}

func (k *recKP) EvictVault(v string) { k.rec.Evict(v) }

func TestForgetEvictsOnlyNamedUserEntry(t *testing.T) {
	usr := &countingUser{cache: map[string]string{"A": "a", "B": "b"}}
	app := newTestApp(nil, usr, nil, nil, nil, nil, nil)

	errs := ForgetEnvLines(context.Background(), app, []string{"X=user(A)"})
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if !slices.Equal(usr.evicted, []string{"A"}) {
		t.Fatalf("evicted %v, want [A]", usr.evicted)
	}
	if _, ok := usr.cache["B"]; !ok {
		t.Fatal("unrelated entry B was evicted")
	}
}

func TestForgetIsIdempotent(t *testing.T) {
	usr := &countingUser{cache: map[string]string{}}
	app := newTestApp(nil, usr, nil, nil, nil, nil, nil)
	for i := 0; i < 2; i++ {
		if errs := ForgetEnvLines(context.Background(), app, []string{"X=user(A)"}); len(errs) != 0 {
			t.Fatalf("run %d: unexpected errors: %v", i, errs)
		}
	}
}

func TestForgetThenResolvePromptsAgain(t *testing.T) {
	usr := &countingUser{cache: map[string]string{}, answers: []string{"wrong", "right"}}
	app := newTestApp(nil, usr, nil, nil, nil, nil, nil)
	ctx := context.Background()

	out, _ := ResolveEnvLines(ctx, app, []string{"X=user(A)"})
	if out[0] != "X=wrong" {
		t.Fatalf("first resolve %q", out[0])
	}
	out, _ = ResolveEnvLines(ctx, app, []string{"X=user(A)"})
	if out[0] != "X=wrong" {
		t.Fatalf("cached resolve %q", out[0])
	}
	ForgetEnvLines(ctx, app, []string{"X=user(A)"})
	out, _ = ResolveEnvLines(ctx, app, []string{"X=user(A)"})
	if out[0] != "X=right" {
		t.Fatalf("resolve after forget %q", out[0])
	}
}

func TestForgetMultipleProviders(t *testing.T) {
	rec := &evictRecorder{}
	app := newTestApp(nil, nil, nil, &recAWS{rec: rec}, &recAzure{rec: rec}, nil, nil)
	errs := ForgetEnvLines(context.Background(), app, []string{
		"A=awssm(MyApp/Db|password)",
		"B=awsps(/my/param)",
		"C=azkv(vault/secret)",
	})
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	want := []string{"sm:MyApp/Db", "ps:/my/param", "vault/secret"}
	if !slices.Equal(rec.keys, want) {
		t.Fatalf("evicted %v, want %v", rec.keys, want)
	}
}

func TestForgetKeepsKeepassVaultUnlocked(t *testing.T) {
	rec := &evictRecorder{}
	usr := &countingUser{cache: map[string]string{"master": "pw"}}
	app := newTestApp(&recKP{rec: rec}, usr, nil, nil, nil, nil, nil)
	errs := ForgetEnvLines(context.Background(), app, []string{
		"A=keepass(db.kdbx|entry)",
		"B=keepass(db.kdbx[user(master)]|entry)",
	})
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(rec.keys) != 0 {
		t.Fatalf("vault evicted: %v", rec.keys)
	}
	if len(usr.evicted) != 0 {
		t.Fatalf("nested master password evicted: %v", usr.evicted)
	}
}

func TestForgetRejectsInvalidInput(t *testing.T) {
	app := newTestApp(nil, nil, nil, nil, nil, nil, nil)
	for _, line := range []string{"no-equals", "1BAD=user(A)", "X=plain", "X=user()"} {
		if errs := ForgetEnvLines(context.Background(), app, []string{line}); len(errs) != 1 {
			t.Errorf("%q: got %d errors, want 1", line, len(errs))
		}
	}
}

func TestForgetHandlerStatus(t *testing.T) {
	usr := &countingUser{cache: map[string]string{"A": "secret-value"}}
	ds := &DaemonServer{App: newTestApp(nil, usr, nil, nil, nil, nil, nil)}

	rec := httptest.NewRecorder()
	ds.handleForget(rec, httptest.NewRequest(http.MethodPost, "/forget", strings.NewReader("X=user(A)")))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	ds.handleForget(rec, httptest.NewRequest(http.MethodPost, "/forget", strings.NewReader("X=plain")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d, want 400", rec.Code)
	}
}

func TestRenderRefreshHeaderResolvesAgain(t *testing.T) {
	usr := &countingUser{cache: map[string]string{"A": "stale"}, answers: []string{"fresh"}}
	ds := &DaemonServer{App: newTestApp(nil, usr, nil, nil, nil, nil, nil)}

	req := httptest.NewRequest(http.MethodPost, "/render", strings.NewReader("X=user(A)"))
	req.Header.Set(RefreshHeader, "1")
	rec := httptest.NewRecorder()
	ds.handleRender(rec, req)
	if got := rec.Body.String(); got != "X=fresh" {
		t.Fatalf("got %q", got)
	}
}

package server

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/it-atelier-gn/desktop-secrets/internal/clientinfo"
	"github.com/it-atelier-gn/desktop-secrets/internal/ipc"
	"github.com/it-atelier-gn/desktop-secrets/internal/memprotect"
)

type ctxKey int

const (
	ctxKeyClientPID ctxKey = iota
)

func ClientPIDFromContext(ctx context.Context) int {
	v, _ := ctx.Value(ctxKeyClientPID).(int)
	return v
}

const RefreshHeader = "X-DesktopSecrets-Refresh"

type DaemonServer struct {
	App      *AppState
	Endpoint string
	token    string
	srv      *http.Server
	ln       net.Listener
}

func NewDaemonServer(app *AppState, token string) (*DaemonServer, error) {
	mux := http.NewServeMux()
	ds := &DaemonServer{
		App:   app,
		token: token,
	}

	mux.HandleFunc("/health", ds.auth(ds.handleHealth))
	mux.HandleFunc("/render", ds.auth(ds.handleRender))
	mux.HandleFunc("/forget", ds.auth(ds.handleForget))

	ds.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			pid, err := ipc.PeerPID(c)
			if err != nil {
				pid = 0
			}
			ctx = context.WithValue(ctx, ctxKeyClientPID, pid)
			ctx = clientinfo.WithInfo(ctx, clientinfo.Lookup(pid))
			return ctx
		},
	}

	ln, endpoint, err := ipc.Listen()
	if err != nil {
		return nil, fmt.Errorf("ipc listen: %w", err)
	}
	ds.ln = ln
	ds.Endpoint = string(endpoint)
	ds.srv.Addr = string(endpoint)

	return ds, nil
}

func (ds *DaemonServer) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-DesktopSecrets-Token")
		if subtle.ConstantTimeCompare([]byte(got), []byte(ds.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	}
}

func (ds *DaemonServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("OK"))
}

func (ds *DaemonServer) handleRender(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	body, err := ioReadAllLimit(r.Body, 5<<20)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(body) == 0 {
		http.Error(w, "empty body", http.StatusBadRequest)
		return
	}

	lines := splitLinesPreserve(string(body))
	for i := range body {
		body[i] = 0
	}
	if r.Header.Get(RefreshHeader) == "1" {
		ForgetEnvLines(r.Context(), ds.App, lines)
	}
	rendered, errs := ResolveEnvLines(r.Context(), ds.App, lines)

	if len(errs) > 0 {
		w.Header().Set("X-EnvTray-Warnings", strconv.Itoa(len(errs)))
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Connection", "close")

	writeAndWipe(w, rendered)
	for i := range rendered {
		rendered[i] = ""
	}
	runtime.GC()
}

func (ds *DaemonServer) handleForget(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	body, err := ioReadAllLimit(r.Body, 5<<20)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(body) == 0 {
		http.Error(w, "empty body", http.StatusBadRequest)
		return
	}
	errs := ForgetEnvLines(r.Context(), ds.App, splitLinesPreserve(string(body)))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Connection", "close")
	if len(errs) > 0 {
		w.WriteHeader(http.StatusBadRequest)
		for _, e := range errs {
			_, _ = fmt.Fprintln(w, errComment(e))
		}
		return
	}
	w.WriteHeader(http.StatusOK)
}

func writeAndWipe(w http.ResponseWriter, lines []string) {
	var total int
	for _, l := range lines {
		total += len(l) + 1
	}
	buf := make([]byte, 0, total)
	for i, l := range lines {
		if i > 0 {
			buf = append(buf, '\n')
		}
		buf = append(buf, l...)
	}
	_, _ = w.Write(buf)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	memprotect.Wipe(buf)
}

func (ds *DaemonServer) Serve() error {
	return ds.srv.Serve(ds.ln)
}

func (ds *DaemonServer) Shutdown(ctx context.Context) error {
	return ds.srv.Shutdown(ctx)
}

func ioReadAllLimit(r io.Reader, limit int64) ([]byte, error) {
	var b strings.Builder
	buf := make([]byte, 4096)
	var total int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > limit {
				return nil, fmt.Errorf("too large")
			}
			b.Write(buf[:n])
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
	}
	return []byte(b.String()), nil
}

func splitLinesPreserve(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Split(s, "\n")
}

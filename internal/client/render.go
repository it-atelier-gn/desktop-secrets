package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/it-atelier-gn/desktop-secrets/internal/ipc"
	"github.com/it-atelier-gn/desktop-secrets/internal/shm"
)

const refreshHeader = "X-DesktopSecrets-Refresh"

func RenderViaDaemon(ctx context.Context, st *shm.DaemonState, tpl []byte) (body []byte, warnings int, err error) {
	return render(ctx, st, tpl, false)
}

func RefreshViaDaemon(ctx context.Context, st *shm.DaemonState, tpl []byte) (body []byte, warnings int, err error) {
	return render(ctx, st, tpl, true)
}

type InvalidReferenceError struct {
	Detail string
}

func (e *InvalidReferenceError) Error() string {
	return "invalid reference: " + e.Detail
}

func ForgetViaDaemon(ctx context.Context, st *shm.DaemonState, tpl []byte) error {
	resp, err := post(ctx, st, "/forget", tpl, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusBadRequest:
		return &InvalidReferenceError{Detail: string(bytes.TrimSpace(b))}
	default:
		return fmt.Errorf("forget failed: %s", bytes.TrimSpace(b))
	}
}

func render(ctx context.Context, st *shm.DaemonState, tpl []byte, refresh bool) (body []byte, warnings int, err error) {
	var headers map[string]string
	if refresh {
		headers = map[string]string{refreshHeader: "1"}
	}
	resp, err := post(ctx, st, "/render", tpl, headers)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return nil, 0, fmt.Errorf("render failed: %s", bytes.TrimSpace(b))
	}
	if v := resp.Header.Get("X-EnvTray-Warnings"); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil {
			warnings = n
		}
	}
	body, err = io.ReadAll(resp.Body)
	return body, warnings, err
}

func post(ctx context.Context, st *shm.DaemonState, path string, payload []byte, headers map[string]string) (*http.Response, error) {
	endpoint := st.Endpoint
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return ipc.Dial(ctx, "", endpoint)
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: transport, Timeout: 120 * time.Second}

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://ipc"+path, bytes.NewReader(payload))
	req.Header.Set("X-DesktopSecrets-Token", st.Token)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return client.Do(req)
}

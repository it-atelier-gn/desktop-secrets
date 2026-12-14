package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/it-atelier-gn/desktop-secrets/internal/approval"
	"github.com/it-atelier-gn/desktop-secrets/internal/audit"
	"github.com/it-atelier-gn/desktop-secrets/internal/clientinfo"
	"github.com/it-atelier-gn/desktop-secrets/internal/env"
)

type forgetCollector struct {
	ctx context.Context
	app *AppState
}

type ctxKeyForget struct{}

func forgetFrom(ctx context.Context) *forgetCollector {
	f, _ := ctx.Value(ctxKeyForget{}).(*forgetCollector)
	return f
}

func (f *forgetCollector) evict(providerKey, providerRef string, evictor approval.Evictor) {
	if evictor == nil {
		return
	}
	evictor(providerKey)
	f.app.Audit.LogDecision(clientinfo.InfoFromContext(f.ctx), audit.DecisionCacheEvicted, providerKey, providerRef, "")
}

func ForgetEnvLines(ctx context.Context, app *AppState, lines []string) []error {
	if app == nil {
		return []error{errors.New("app state is nil")}
	}
	f := &forgetCollector{ctx: ctx, app: app}
	fctx := context.WithValue(ctx, ctxKeyForget{}, f)

	var errs []error
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		rawKey, rawVal, ok := strings.Cut(line, "=")
		if !ok {
			errs = append(errs, errors.New("expected KEY=reference"))
			continue
		}
		key := strings.TrimSpace(rawKey)
		val := strings.TrimSpace(rawVal)
		if !env.IsValidKey(key) {
			errs = append(errs, fmt.Errorf("invalid environment variable name %q", key))
			continue
		}
		if !isProviderExpr(val) {
			errs = append(errs, fmt.Errorf("key %s: not a secret reference", key))
			continue
		}
		if _, err := parseAndResolve(fctx, app, 0, val); err != nil {
			errs = append(errs, fmt.Errorf("key %s: %w", key, err))
		}
	}
	return errs
}

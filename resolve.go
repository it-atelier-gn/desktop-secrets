package desktopsecrets

import (
	"context"
	"fmt"
	"os"
	osuser "os/user"
	"strings"
	"time"

	"github.com/it-atelier-gn/desktop-secrets/internal/audit"
	"github.com/it-atelier-gn/desktop-secrets/internal/client"
	"github.com/it-atelier-gn/desktop-secrets/internal/policy"
	"github.com/it-atelier-gn/desktop-secrets/internal/server"
	"github.com/it-atelier-gn/desktop-secrets/internal/shm"
	"github.com/it-atelier-gn/desktop-secrets/internal/utils"
)

var initialized bool

func Init() bool {
	initialized = true
	for _, arg := range os.Args[1:] {
		if arg == "--daemon" {
			utils.ApplySetenvArgs(os.Args[1:])
			server.RunDaemon()
			return true
		}
	}
	if len(os.Args) > 1 && os.Args[1] == policy.SetFlag {
		runSetMachinePolicy(os.Args[2:])
		return true
	}
	return false
}

func runSetMachinePolicy(args []string) {
	f, err := policy.ParseArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", policy.SetFlag, err)
		os.Exit(2)
	}
	if err := policy.Save(f); err != nil {
		fmt.Fprintf(os.Stderr, "cannot write %s: %v\n", policy.Location, err)
		os.Exit(1)
	}
	if err := audit.RegisterEventSource(); err != nil {
		fmt.Fprintf(os.Stderr, "cannot register event source: %v\n", err)
	}
	by := ""
	if u, err := osuser.Current(); err == nil {
		by = " by " + u.Username
	}
	audit.LogPolicyChange(fmt.Sprintf("Minimum settings in %s changed%s: retrieval_approval=%t min_approval_factor=%q max_unlock_ttl=%d",
		policy.Location, by, f.RetrievalApproval, f.MinApprovalFactor, f.MaxUnlockTTL))
}

func ResolveSecret(ref string) (string, error) {
	return resolveSecret(ref, client.RenderViaDaemon)
}

func RefreshSecret(ref string) (string, error) {
	return resolveSecret(ref, client.RefreshViaDaemon)
}

func ForgetSecret(ref string) error {
	ctx, cancel, st, err := connect()
	if err != nil {
		return err
	}
	defer cancel()
	return client.ForgetViaDaemon(ctx, st, []byte("RESULT="+ref))
}

type renderFunc func(context.Context, *shm.DaemonState, []byte) ([]byte, int, error)

func connect() (context.Context, context.CancelFunc, *shm.DaemonState, error) {
	if !initialized {
		return nil, nil, nil, fmt.Errorf("desktopsecrets.Init() must be called at the start of main()")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	st, err := client.EnsureDaemonRunning(ctx)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	return ctx, cancel, st, nil
}

func resolveSecret(ref string, render renderFunc) (string, error) {
	ctx, cancel, st, err := connect()
	if err != nil {
		return "", err
	}
	defer cancel()

	out, warnings, err := render(ctx, st, []byte("RESULT="+ref))
	if err != nil {
		return "", err
	}
	if warnings > 0 {
		return "", fmt.Errorf("desktopsecrets: failed to resolve %q (see daemon log / audit log)", ref)
	}

	return strings.Split(string(out), "RESULT=")[1], nil
}

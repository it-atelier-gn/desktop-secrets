package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	desktopsecrets "github.com/it-atelier-gn/desktop-secrets"
	"github.com/it-atelier-gn/desktop-secrets/internal/client"
	"github.com/it-atelier-gn/desktop-secrets/internal/env"
	"github.com/it-atelier-gn/desktop-secrets/internal/version"
)

func main() {
	if desktopsecrets.Init() {
		return
	}

	var versionFlag, forgetFlag, refreshFlag bool
	flag.BoolVar(&versionFlag, "version", false, "print version")
	flag.BoolVar(&forgetFlag, "forget", false, "discard the cached values of the given references without resolving them")
	flag.BoolVar(&refreshFlag, "refresh", false, "discard the cached values of the given references, then resolve them again")
	flag.Parse()

	if versionFlag {
		version.PrintVersion()
		return
	}

	args := flag.Args()

	if forgetFlag && refreshFlag {
		fmt.Fprintln(os.Stderr, "getsec: --forget and --refresh cannot be combined")
		os.Exit(2)
	}
	if forgetFlag && len(args) == 0 {
		fmt.Fprintln(os.Stderr, "getsec: --forget needs at least one KEY=reference")
		os.Exit(2)
	}

	cliCtx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	st, err := client.EnsureDaemonRunning(cliCtx)
	if err != nil {
		log.Fatalf("cannot start or reach daemon: %v", err)
	}

	b := env.ExpandClientEnvBytes([]byte(strings.Join(args, "\n")))

	if forgetFlag {
		if err := client.ForgetViaDaemon(cliCtx, st, b); err != nil {
			var inv *client.InvalidReferenceError
			if errors.As(err, &inv) {
				fmt.Fprintf(os.Stderr, "getsec: %v\n", err)
				os.Exit(2)
			}
			log.Fatalf("forget failed: %v", err)
		}
		return
	}

	render := client.RenderViaDaemon
	if refreshFlag {
		render = client.RefreshViaDaemon
	}
	out, warnings, err := render(cliCtx, st, b)
	if err != nil {
		log.Fatalf("render failed: %v", err)
	}

	fmt.Print(string(out))

	if warnings > 0 {
		fmt.Fprintf(os.Stderr, "getsec: %d secret(s) failed to resolve (see comments above)\n", warnings)
		os.Exit(2)
	}
}

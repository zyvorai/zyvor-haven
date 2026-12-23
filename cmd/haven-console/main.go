// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/zyvorai/haven/internal/api"
	"github.com/zyvorai/haven/internal/auth"
	"github.com/zyvorai/haven/internal/consoleweb"
	"github.com/zyvorai/haven/internal/idp"
	"github.com/zyvorai/haven/internal/plane"
)

// dist holds the built UI (`make ui-build`); a fresh clone has only the tracked .gitkeep so that
// `go test ./...` compiles without a UI build. all: includes that dotfile.
//
//go:embed all:dist
var uiFS embed.FS

func main() {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}

	be, err := newBackend()
	if err != nil {
		log.Fatalf("identity backend: %v", err)
	}

	pr, err := plane.NewReaderFromEnv()
	if err != nil {
		log.Printf("plane reader: %v", err)
	}

	if realm := os.Getenv("HAVEN_BOOTSTRAP_REALM"); realm != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		var err error
		if c := be.Client(); c == nil {
			err = errors.New("identity backend not connected")
		} else {
			err = c.BootstrapRealm(ctx, realm)
		}
		if err != nil {
			// #nosec G706 -- realm is operator config from the environment, quoted with %q
			log.Printf("bootstrap realm %q: %v", realm, err)
		} else {
			// #nosec G706 -- realm is operator config from the environment, quoted with %q
			log.Printf("bootstrap realm %q ok", realm)
		}
		cancel()
	}

	// Sign-in does not register addresses taken from requests, so register the
	// configured one here.
	if base := api.ConsolePublicURL(); base != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		if c := be.Client(); c == nil {
			log.Print("WARN: HAVEN_CONSOLE_PUBLIC_URL not registered: identity backend not connected")
		} else if err := c.EnsureHavenConsoleClient(ctx, idp.BootstrapRealm(), base); err != nil {
			log.Printf("WARN: registering HAVEN_CONSOLE_PUBLIC_URL: %v", err)
		}
		cancel()
	}

	idpURL, _ := be.Config()
	if w := api.AdminGateWarning(idpURL); w != "" {
		log.Print(w)
	}

	for _, w := range api.TrustProxyWarnings(os.Getenv) {
		log.Print("WARN: ", w)
	}

	apiHandler := api.NewRouter(be, pr, auth.NewStoreFromEnv())

	dist, err := fs.Sub(uiFS, "dist")
	if err != nil {
		log.Fatalf("embed dist: %v", err)
	}
	if _, err := fs.Stat(dist, "index.html"); err != nil {
		log.Printf("warning: the UI is not embedded (no dist/index.html); run `make ui-build` before building haven-console")
	}
	handler := consoleweb.Handler(dist, apiHandler, func(ctx context.Context) error {
		c := be.Client()
		if c == nil {
			return errors.New("identity backend not connected")
		}
		if st, err := c.Status(ctx); err != nil || st == nil || !st.Connected {
			return errors.New("identity backend unreachable")
		}
		return nil
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		// #nosec G706 -- addr is operator config from the environment, quoted with %q
		log.Printf("haven-console listening on %q", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

// newBackend builds the identity backend, the in-house haven-idp. The legacy
// HAVEN_IDP_BACKEND switch is only checked so a stale value fails loudly.
func newBackend() (idp.Backend, error) {
	switch b := strings.ToLower(strings.TrimSpace(os.Getenv("HAVEN_IDP_BACKEND"))); b {
	case "", "native":
		return newNativeBackend()
	default:
		return nil, fmt.Errorf("unsupported HAVEN_IDP_BACKEND %q (haven-idp is the only backend; unset it or use \"native\")", b)
	}
}

// secretFromEnv reads NAME, or the file named by NAME_FILE.
func secretFromEnv(name string) (string, error) {
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	if f := os.Getenv(name + "_FILE"); f != "" {
		b, err := os.ReadFile(f) // #nosec G304 G703 -- operator-supplied secret path
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", nil
}

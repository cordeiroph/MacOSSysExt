package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/cordeiroph/MacOSSysExt/internal/controller"
)

func main() {
	addr       := flag.String("addr",        ":50051", "gRPC listen address (host:port or unix:///path)")
	token      := flag.String("token",       "",       "shared auth token clients must present (empty = no auth)")
	cert       := flag.String("cert",        "",       "TLS certificate file — enables TLS when set")
	key        := flag.String("key",         "",       "TLS private key file")
	clientCert := flag.String("client-cert", "",       "expected client certificate — enables mTLS with cert pinning (requires -cert/-key)")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr,
			"Usage: sudo %s [-addr <addr>] [-token <secret>] [-cert <file> -key <file>] [-client-cert <file>]\n\nFlags:\n",
			os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	if os.Getuid() != 0 {
		fmt.Fprintln(os.Stderr, "error: must run as root — sudo ./file-monitor")
		os.Exit(1)
	}

	h, err := controller.Init(controller.Config{
		Addr:           *addr,
		Token:          *token,
		CertFile:       *cert,
		KeyFile:        *key,
		ClientCertFile: *clientCert,
	})
	if err != nil {
		slog.Error("init failed", "error", err)
		os.Exit(1)
	}
	defer h.Close()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sig:
		slog.Info("shutting down")
	case err := <-h.FatalErr():
		if err != nil {
			slog.Error("fatal error, shutting down", "error", err)
			defer os.Exit(1)
		}
	}
}

// Command client connects to the ES monitor gRPC server, subscribes to the
// three events managed by sysext, and prints every received event message.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/cordeiroph/MacOSSysExt/internal/certpin"
	pb "github.com/cordeiroph/MacOSSysExt/pkg/monitor"
)

// editTextWatchedExts lists the file extensions the client analyses when EditText
// opens a file. .txt events are blocked; all others are logged and allowed.
var editTextWatchedExts = []string{".txt", ".doc", ".docx"}

var eventTypeNames = map[pb.ESEventType]string{
	pb.ESEventAuthOpen:     "AUTH_OPEN",
}

func main() {
	addr       := flag.String("addr",        "localhost:50051", "gRPC server address (host:port or unix:///path)")
	id         := flag.String("id",          "es-client",       "client display label")
	token      := flag.String("token",       "",                "shared auth token (must match server -token flag)")
	caFile     := flag.String("ca",          "",                "CA certificate file — enables TLS when set")
	certFile   := flag.String("cert",        "",                "client certificate file — enables mTLS when set")
	keyFile    := flag.String("key",         "",                "client private key file (required with -cert)")
	serverCert := flag.String("server-cert", "",                "server certificate file — enables TLS with SPKI cert pinning")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr,
			"Usage: %s [-addr <addr>] [-id <label>] [-token <secret>] [-ca <file>] [-server-cert <file>] [-cert <file> -key <file>]\n\nFlags:\n",
			os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	var dialOpts []grpc.DialOption
	switch {
	case *serverCert != "":
		// TLS with SPKI cert pinning. Standard chain verification — including
		// hostname validation — is replaced by an exact SPKI pin check, which
		// also handles self-signed certificates. Both bypasses are intentional:
		// the pin is the sole trust anchor.
		pin, err := certpin.LoadPin(*serverCert)
		if err != nil {
			slog.Error("load server cert pin", "error", err)
			os.Exit(1)
		}
		tlsCfg := &tls.Config{
			InsecureSkipVerify:    true, // chain and hostname verification both bypassed; SPKI pin is the sole trust anchor
			VerifyPeerCertificate: certpin.Verifier(pin),
		}
		if *certFile != "" {
			// mTLS: attach client certificate.
			tlsCert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
			if err != nil {
				slog.Error("load client cert", "error", err)
				os.Exit(1)
			}
			tlsCfg.Certificates = []tls.Certificate{tlsCert}
		}
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	case *caFile != "":
		creds, err := credentials.NewClientTLSFromFile(*caFile, "")
		if err != nil {
			slog.Error("load CA cert", "error", err)
			os.Exit(1)
		}
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(creds))
	default:
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}

	conn, err := grpc.NewClient(*addr, dialOpts...)
	if err != nil {
		slog.Error("dial failed", "addr", *addr, "error", err)
		os.Exit(1)
	}
	defer conn.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if *token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+*token)
	}

	client := pb.NewESMonitorClient(conn)
	stream, err := client.Subscribe(ctx)
	if err != nil {
		slog.Error("subscribe failed", "error", err)
		os.Exit(1)
	}

	err = stream.Send(&pb.ClientMessage{
		Subscribe: &pb.SubscriptionConfig{
			ID: *id,
			EventTypes: []pb.ESEventType{
				pb.ESEventAuthOpen,
				pb.ESEventAuthExec,
				pb.ESEventNotifyFork,
			},
			WatchedProcessPaths: []string{
				"TextEdit",
				"sublime_text",
			},
		},
	})
	if err != nil {
		slog.Error("send subscription config", "error", err)
		os.Exit(1)
	}

	slog.Info("subscribed", "server", *addr, "label", *id)

	for {
		notif, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			slog.Info("server closed the stream")
			return
		}
		if err != nil {
			if ctx.Err() != nil {
				slog.Info("shutting down")
				return
			}
			slog.Error("recv failed", "error", err)
			os.Exit(1)
		}

		printEvent(notif)

		// AUTH decisions: inspect EditText file-open events for watched extensions.
		// .txt → block; .doc/.docx → log and allow; everything else → allow silently.
		if notif.IsAuth && notif.EventID != "" {
			allow := true
			if strings.Contains(notif.ProcessPath, "TextEdit") && notif.Open != nil {
				for _, ext := range editTextWatchedExts {
					if strings.HasSuffix(notif.Open.Path, ext) {
						if ext == ".txt" {
							allow = false
							slog.Info("blocking EditText open", "file", notif.Open.Path)
						} else {
							slog.Info("observed EditText open", "file", notif.Open.Path)
						}
						break
					}
				}
			}
			if err := stream.Send(&pb.ClientMessage{
				Decision: &pb.AuthDecision{
					EventID: notif.EventID,
					Allow:   allow,
				},
			}); err != nil {
				slog.Warn("send decision failed", "event_id", notif.EventID, "error", err)
			}
		}
	}
}

// printEvent logs a structured event line for every notification.
func printEvent(n *pb.EventNotification) {
	args := []any{
		"type", eventTypeName(n.EventType),
		"pid", n.PID,
		"process", n.ProcessPath,
	}
	switch {
	case n.Open != nil:
		args = append(args, "file", n.Open.Path, "flags", n.Open.Fflag)
	case n.Exec != nil:
		args = append(args, "target", n.Exec.Path)
	case n.Fork != nil:
		args = append(args, "child_pid", n.Fork.ChildPID)
	case n.Exit != nil:
		args = append(args, "exit_status", n.Exit.Stat)
	case n.Unlink != nil:
		args = append(args, "file", n.Unlink.Path)
	case n.Rename != nil:
		args = append(args, "src", n.Rename.Source, "dst", n.Rename.Destination)
	case n.Write != nil:
		args = append(args, "file", n.Write.Path)
	}
	slog.Info("event", args...)
}

func eventTypeName(t pb.ESEventType) string {
	if name, ok := eventTypeNames[t]; ok {
		return name
	}
	return "UNKNOWN"
}

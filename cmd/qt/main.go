// Command qt is the quick-tunnel server and client.
//
//	qt server -c server.yaml
//	qt client -c client.yaml
//	qt genkey
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/client"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/config"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/metrics"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/secure"
	"github.com/KexiChanProjectProxy/quick-tunnel/internal/server"
)

var version = "dev"

func usage() {
	fmt.Fprintf(os.Stderr, `quick-tunnel %s

usage:
  qt server -c server.yaml   run the public server
  qt client -c client.yaml   run the client next to the private services
  qt genkey                  print a new key pair
  qt pubkey <private_key>    print the public key of a private key
`, version)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "server":
		err = runServer(os.Args[2:])
	case "client":
		err = runClient(os.Args[2:])
	case "genkey":
		err = genkey()
	case "pubkey":
		err = pubkey(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println(version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "qt:", err)
		os.Exit(1)
	}
}

func configFlag(name string, args []string) (string, error) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	path := fs.String("c", name+".yaml", "configuration file")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	return *path, nil
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func runServer(args []string) error {
	path, err := configFlag("server", args)
	if err != nil {
		return err
	}
	c, err := config.LoadServer(path)
	if err != nil {
		return err
	}
	log, err := c.Logger()
	if err != nil {
		return err
	}
	slog.SetDefault(log)
	ctx, cancel := signalContext()
	defer cancel()
	cfg, err := c.Build(ctx, log)
	if err != nil {
		return err
	}
	srv, err := server.New(cfg)
	if err != nil {
		return err
	}
	reg := metrics.NewRegistry(srv.Collector())
	writers, err := c.BuildRemoteWriters(log, reg, "quick-tunnel/"+version)
	if err != nil {
		return err
	}
	if len(writers) > 0 {
		reg.MustRegister(metrics.RemoteWriteCollector(writers...))
	}
	if err := c.StartMetrics(log, reg, srv.AdminHandler(c.PprofEnabled())); err != nil {
		return err
	}
	wait := config.RunRemoteWriters(ctx, writers)
	err = srv.Serve(ctx)
	cancel() // Serve can end on its own; stop the writers either way
	wait()
	return err
}

func runClient(args []string) error {
	path, err := configFlag("client", args)
	if err != nil {
		return err
	}
	c, err := config.LoadClient(path)
	if err != nil {
		return err
	}
	log, err := c.Logger()
	if err != nil {
		return err
	}
	slog.SetDefault(log)
	cfgs, err := c.Build(log)
	if err != nil {
		return err
	}
	var clients []*client.Client
	for _, cfg := range cfgs {
		cfg.Version = version
		cl, err := client.New(cfg)
		if err != nil {
			return err
		}
		clients = append(clients, cl)
	}
	ctx, cancel := signalContext()
	defer cancel()
	client.RunAll(ctx, clients)
	return nil
}

func genkey() error {
	kp, err := secure.GenerateKeypair()
	if err != nil {
		return err
	}
	fmt.Printf("private_key: %s\npublic_key:  %s\n", secure.EncodeKey(kp.Private), secure.EncodeKey(kp.Public))
	return nil
}

func pubkey(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: qt pubkey <private_key>")
	}
	priv, err := secure.DecodeKey(args[0])
	if err != nil {
		return err
	}
	kp, err := secure.KeypairFromPrivate(priv)
	if err != nil {
		return err
	}
	fmt.Println(secure.EncodeKey(kp.Public))
	return nil
}

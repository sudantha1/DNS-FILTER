package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"fluxdns/internal/config"
	"fluxdns/internal/resolver"
	"fluxdns/internal/server"
)

func main() {
	statePath := flag.String("state", "./data/state.json", "Path to persistent state file")
	flag.Parse()

	store, err := config.NewStore(*statePath)
	if err != nil {
		log.Fatalf("init config store: %v", err)
	}

	stats := resolver.NewStatsResolver(200)
	upstream := resolver.NewUpstreamResolver(store)

	// Milestone 1 Pipeline: Stats -> Upstream
	// (Milestones 2-4 will plug RateLimit, CustomDNS, Rebinding, Blocking, and Cache right here!)
	chain := resolver.Chain(stats, upstream)

	srv, err := server.New(store, chain, stats)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}

	if err := srv.Start(); err != nil {
		log.Fatalf("start server: %v", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("shutting down FluxDNS...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Stop(ctx)
}

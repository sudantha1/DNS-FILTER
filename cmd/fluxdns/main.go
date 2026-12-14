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

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	store, err := config.NewStore(*statePath)
	if err != nil {
		log.Fatalf("init config store: %v", err)
	}

	stats := resolver.NewStatsResolver(200)
	rateLimit := resolver.NewRateLimitResolver(rootCtx, store)
	customDNS := resolver.NewCustomDNSResolver(store)
	rebinding := resolver.NewRebindingResolver(store)
	blocking := resolver.NewBlockingResolver(rootCtx, store, "./data/lists")
	caching := resolver.NewCachingResolver(rootCtx, store)
	upstream := resolver.NewUpstreamResolver(store)

	// Full Production Pipeline
	chain := resolver.Chain(stats, rateLimit, customDNS, rebinding, blocking, caching, upstream)

	srv, err := server.New(store, chain, stats, blocking, caching)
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
	rootCancel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Stop(ctx)
}

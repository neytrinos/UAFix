package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/G0delian/sentinelx/server/api"
	"github.com/G0delian/sentinelx/server/internal/runner"
)

func main() {
	var (
		sentinelxBin = flag.String("sentinelx", envOr("SENTINELX_BIN", "./SentinelX"), "path to SentinelX binary")
		addr         = flag.String("addr", envOr("ADDR", ":8080"), "listen address")
		timeout      = flag.Duration("timeout", 5*time.Minute, "per-request analysis timeout")
	)
	flag.Parse()

	r := runner.New(runner.Config{
		BinaryPath: *sentinelxBin,
		Timeout:    *timeout,
	})

	h := api.NewHandler(r)

	log.Printf("SentinelX server listening on %s (binary: %s)", *addr, *sentinelxBin)
	if err := http.ListenAndServe(*addr, h.Routes()); err != nil {
		log.Fatal(err)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

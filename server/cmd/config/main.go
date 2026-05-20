// sentinelx-config — manage the .sentinelx.json project configuration.
//
// Commands:
//
//	init      Create a default config in the current directory
//	show      Print the current effective config as JSON
//	validate  Check that the config file parses without errors
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/G0delian/sentinelx/server/internal/config"
)

func main() {
	cfgFile := flag.String("config", config.DefaultFile, "config file path")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: sentinelx-config [--config FILE] <command>\n\n")
		fmt.Fprintf(os.Stderr, "Commands:\n")
		fmt.Fprintf(os.Stderr, "  init      Create default %s\n", config.DefaultFile)
		fmt.Fprintf(os.Stderr, "  show      Print effective config\n")
		fmt.Fprintf(os.Stderr, "  validate  Validate config file\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(1)
	}

	switch flag.Arg(0) {
	case "init":
		cmdInit(*cfgFile)
	case "show":
		cmdShow(*cfgFile)
	case "validate":
		cmdValidate(*cfgFile)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", flag.Arg(0))
		flag.Usage()
		os.Exit(1)
	}
}

func cmdInit(path string) {
	if _, err := os.Stat(path); err == nil {
		log.Fatalf("%s already exists; delete it first to reinitialize", path)
	}
	if err := config.Save(path, config.Defaults()); err != nil {
		log.Fatalf("write config: %v", err)
	}
	fmt.Printf("Created %s\n", path)
}

func cmdShow(path string) {
	cfg, err := config.Load(path)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		log.Fatalf("encode: %v", err)
	}
}

func cmdValidate(path string) {
	if _, err := config.Load(path); err != nil {
		fmt.Fprintf(os.Stderr, "✗  %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("✓  %s is valid\n", path)
}

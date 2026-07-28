// Client CLI for the banner fingerprint identification system.
// Usage: banner-client [--server <url>] <input.json>
package main

import (
	"flag"
	"fmt"
	"os"

	"awesomeProject1/internal/client"
)

func main() {
	serverURL := flag.String("server", "http://localhost:8080", "Fingerprint server URL")
	flag.Parse()

	args := flag.Args()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: %s [--server <url>] <input.json>\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Example: %s --server http://localhost:8080 data/input.json\n", os.Args[0])
		os.Exit(1)
	}

	inputFile := args[0]

	if err := client.Run(inputFile, *serverURL); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

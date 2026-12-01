// SPDX-License-Identifier: MIT
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel"
)

func main() {
	if len(os.Args) != 3 || os.Args[1] != "--service" {
		fmt.Fprintln(os.Stderr, "This binary is a Windows service host for VC AmneziaWG.")
		os.Exit(2)
	}

	configPath, err := filepath.Abs(os.Args[2])
	if err != nil {
		log.Fatalf("cannot resolve AmneziaWG config path: %v", err)
	}

	root := filepath.Dir(filepath.Dir(configPath))
	conf.PresetRootDirectory(root)

	if err := tunnel.Run(configPath); err != nil {
		log.Printf("AmneziaWG service stopped with error: %v", err)
		os.Exit(1)
	}
}

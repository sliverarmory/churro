// targetspec changes only the TLS storage model and linker of a compiler-provided
// Windows target. It is used solely to build the Rust E2E fixture with a std
// library that uses Windows TLS APIs rather than loader-managed static TLS.
package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: targetspec LINKER < builtin-target.json > fixture-target.json")
		os.Exit(2)
	}
	var spec map[string]any
	if err := json.NewDecoder(os.Stdin).Decode(&spec); err != nil {
		panic(err)
	}
	if spec["os"] != "windows" || spec["has-thread-local"] != true {
		panic("expected a Windows target with native TLS")
	}
	spec["has-thread-local"] = false
	spec["linker"] = os.Args[1]
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(spec); err != nil {
		panic(err)
	}
}

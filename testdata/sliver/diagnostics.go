package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Retain compiler diagnostics only; the complete server JSON log can contain
// environment and generated runtime configuration that does not belong in CI.
func compilerErrors(serverRoot string) string {
	file, err := os.Open(filepath.Join(serverRoot, "logs", "sliver.json"))
	if err != nil {
		return fmt.Sprintf("read compiler log: %v", err)
	}
	defer file.Close()
	var output strings.Builder
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 4*1024*1024)
	for scanner.Scan() {
		var entry struct {
			Package string `json:"pkg"`
			Stream  string `json:"stream"`
			Level   string `json:"level"`
			Message string `json:"msg"`
		}
		if json.Unmarshal(scanner.Bytes(), &entry) == nil && entry.Package == "gogo" && entry.Stream == "compiler" && (entry.Level == "error" || strings.HasPrefix(entry.Message, "--- stderr ---")) {
			output.WriteString(entry.Message)
			output.WriteByte('\n')
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(&output, "read compiler diagnostics: %v\n", err)
	}
	return output.String()
}

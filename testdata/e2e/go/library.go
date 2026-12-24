package main

import "C"

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func verifyHTTP() error {
	client := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Get("https://example.com/")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("expected HTTP 200, got %s", response.Status)
	}
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	return nil
}

//export StartW
func StartW() {
	result := make(chan error, 1)
	go func() { result <- verifyHTTP() }()
	if err := <-result; err != nil {
		fmt.Fprintln(os.Stderr, "Go fixture:", err)
		os.Exit(1)
	}
	if _, err := fmt.Fprintln(os.Stdout, "CHURRO_E2E_GO_HTTP_200"); err != nil {
		os.Exit(1)
	}
}

func main() {}

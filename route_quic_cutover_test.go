package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// Child process runs in the fixture's client or remote-server network namespace.
func TestRouteQUICFixture(t *testing.T) {
	role := os.Getenv("VPNGUARD_QUIC_FIXTURE")
	if role == "" {
		t.Skip("requires isolated route fixture")
	}
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	cert, leaf := fixture.TLS.Certificates[0], fixture.Certificate()
	fixture.Close()
	addr := "198.51.100.5:9443"
	if role == "server" {
		pc, err := net.ListenPacket("udp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		server := http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip, _, _ := net.SplitHostPort(r.RemoteAddr)
			fmt.Fprint(w, ip)
		})}
		fmt.Println("ready")
		if err := server.Serve(pc); err != nil {
			t.Fatal(err)
		}
		return
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	transport := &http3.Transport{TLSClientConfig: &tls.Config{ServerName: "example.com", RootCAs: roots}}
	defer func() { transport.Close() }()
	client := http.Client{Transport: transport, Timeout: 4 * time.Second}
	commands := bufio.NewScanner(os.Stdin)
	for commands.Scan() {
		if commands.Text() == "reconnect" {
			transport.Close()
			transport = &http3.Transport{TLSClientConfig: &tls.Config{ServerName: "example.com", RootCAs: roots}}
			client.Transport = transport
		}
		resp, err := client.Get("https://" + addr)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.ProtoMajor != 3 {
			t.Fatal(resp.Proto, err)
		}
		fmt.Println(string(data))
	}
}

func quicFixture(t *testing.T, pid, role string) (io.Writer, func() string) {
	t.Helper()
	bin, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "nsenter", "-t", pid, "-n", bin, "-test.run", "^TestRouteQUICFixture$")
	cmd.Env = append(os.Environ(), "VPNGUARD_QUIC_FIXTURE="+role)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { input.Close(); cmd.Process.Kill(); cmd.Wait() })
	lines := make(chan string, 8)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(output)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
	}()
	return input, func() string {
		t.Helper()
		select {
		case line := <-lines:
			if strings.Contains(line, "FAIL:") {
				t.Fatalf("%s: %s", line, <-lines)
			}
			return line
		case <-time.After(8 * time.Second):
			t.Fatal("HTTP/3 fixture timed out")
		}
		return ""
	}
}

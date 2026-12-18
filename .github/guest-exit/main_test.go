package main

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestTimingControlPreservesConnect(t *testing.T) {
	for _, target := range []string{"claude.ai", "example.invalid"} {
		a, b := net.Pipe()
		request := "CONNECT " + target + ":443 HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
		go func() {
			defer b.Close()
			io.WriteString(b, request)
		}()
		start := time.Now()
		stream := delayClaude(a, 10*time.Millisecond)
		if target == "claude.ai" && time.Since(start) < 10*time.Millisecond {
			t.Fatal("fault was not injected")
		}
		received, err := io.ReadAll(stream)
		stream.Close()
		if err != nil || string(received) != request {
			t.Fatal("changed CONNECT request")
		}
	}
}

func TestGuestOnly(t *testing.T) {
	if !hostname.MatchString("fresh-guest-name-here.trycloudflare.com") {
		t.Fatal("guest hostname")
	}
	for _, host := range []string{"localhost", "guest.example", "guest.trycloudflare.com.invalid",
		"guest.trycloudflare.com:443", "user@guest.trycloudflare.com", "127.0.0.1"} {
		if hostname.MatchString(host) {
			t.Fatal("unexpected guest transport")
		}
	}
	allowed := map[string]bool{"claude.ai": true}
	if destination("CONNECT claude.ai:443 HTTP/1.1", allowed) != "claude.ai" {
		t.Fatal("valid probe denied")
	}
	for _, line := range []string{"CONNECT claude.ai:80 HTTP/1.1", "CONNECT user@claude.ai:443 HTTP/1.1",
		"CONNECT localhost:443 HTTP/1.1", "CONNECT claude.ai.attacker.test:443 HTTP/1.1",
		"GET claude.ai:443 HTTP/1.1", "CONNECT 127.0.0.1:443 HTTP/1.1", "CONNECT :443 HTTP/1.1"} {
		if destination(line, allowed) != "" {
			t.Fatal("target restriction")
		}
	}
	for _, addr := range []string{"10.0.0.1", "127.0.0.1", "::1", "169.254.169.254", "100.64.0.2", "198.18.1.1", "fe80::1"} {
		if public(netip.MustParseAddr(addr)) {
			t.Fatal("non-public address")
		}
	}
}

package main

import (
	"net/netip"
	"testing"
)

func TestGuestOnly(t *testing.T) {
	for _, host := range []string{"fresh-guest-name-here.trycloudflare.com", "0123456789abcd.lhr.life",
		"0123456789abcd.app.lhr.life"} {
		if !hostname.MatchString(host) {
			t.Fatal("guest transport hostname")
		}
	}
	for _, host := range []string{"localhost", "guest.example", "guest.trycloudflare.com.invalid",
		"0123456789abcd.lhr.life:443", "user@0123456789abcd.lhr.life", "localhost.run", "127.0.0.1"} {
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

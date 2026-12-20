package main

import (
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestControlPlaneSharesRestrictedExit(t *testing.T) {
	t.Setenv("GUEST_MODE", "continuity")
	for _, host := range []string{"broker.actions.githubusercontent.com", "pipelines.actions.githubusercontent.com",
		"results-receiver.actions.githubusercontent.com"} {
		if destination("CONNECT "+host+":443 HTTP/1.1", nil) != host {
			t.Fatal("missing Actions control path")
		}
	}
	for _, host := range []string{"actions.githubusercontent.com", "foo.githubusercontent.com", "example.invalid",
		"foo.actions.githubusercontent.com.example", "a.b.actions.githubusercontent.com", "u@a.actions.githubusercontent.com",
		"api.anthropic.com", "localhost", "127.0.0.1"} {
		if destination("CONNECT "+host+":443 HTTP/1.1", nil) != "" {
			t.Fatal("unexpected destination accepted")
		}
	}
	if destination("CONNECT broker.actions.githubusercontent.com:80 HTTP/1.1", nil) != "" {
		t.Fatal("unexpected port")
	}
	t.Setenv("GUEST_MODE", "strict")
	if destination("CONNECT broker.actions.githubusercontent.com:443 HTTP/1.1", nil) != "" {
		t.Fatal("unexpected control path outside DNS test")
	}
}

func TestTimingControlPreservesConnect(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("GUEST_MODE", "continuity")
	for _, target := range []string{"claude.ai", "example.invalid", "claude.ai.example.invalid"} {
		for _, name := range []string{"watch-connect", "await-stall"} {
			if err := os.WriteFile(name, nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		a, b := net.Pipe()
		request := "CONNECT " + target + ":443 HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
		reply := "HTTP/1.1 200 Connection established\r\n\r\n"
		received := make(chan string, 1)
		go func() {
			defer b.Close()
			io.WriteString(b, request)
			buf, _ := io.ReadAll(b)
			received <- string(buf)
		}()
		calls := 0
		stream := delayClaude(a, 10*time.Millisecond, func() { calls++ })
		buf := make([]byte, len(request))
		if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != request || calls != 0 {
			t.Fatal("changed CONNECT request or premature hold")
		}
		if _, err := os.Stat("connect-seen"); (err == nil) != (target == "claude.ai") {
			t.Fatal("wrong CONNECT observation")
		}
		if _, err := os.Stat("stall-entered"); !os.IsNotExist(err) {
			t.Fatal("early stall barrier")
		}
		start := time.Now()
		io.WriteString(stream, reply)
		want := 0
		if target == "claude.ai" {
			if time.Since(start) < 10*time.Millisecond {
				t.Fatal("missing post-CONNECT stall")
			}
			want = 1
		}
		if calls != want {
			t.Fatal("wrong target or response not held")
		}
		if _, err := os.Stat("stall-entered"); (err == nil) != (target == "claude.ai") {
			t.Fatal("wrong stall observation")
		}
		for _, name := range []string{"connect-seen", "stall-entered"} {
			if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
		io.WriteString(stream, "test")
		stream.Close()
		if <-received != reply+"test" || calls != want {
			t.Fatal("changed reply or repeated hold")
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

func TestGuestAllocation(t *testing.T) {
	var a allocation
	for i := 0; i < maxSessions; i++ {
		if !a.enter() || a.enter() {
			t.Fatal("session not exclusive")
		}
		a.active.Store(false)
	}
	if a.enter() {
		t.Fatal("exceeded transport limit")
	}
	var b allocation
	b.streams.Store(maxStreams)
	if b.enter() {
		t.Fatal("budget reset")
	}
}

type fakeSession struct{ calls int }

func (s *fakeSession) Open() (net.Conn, error) {
	s.calls++
	a, b := net.Pipe()
	b.Close()
	return a, nil
}

func TestTransportGap(t *testing.T) {
	a, b := new(fakeSession), new(fakeSession)
	r := newRoute(a)
	first, err := r.open(time.Second)
	if err != nil {
		t.Fatal("initial channel")
	}
	first.Close()
	r.disconnect()
	if _, err := r.open(time.Millisecond); err == nil {
		t.Fatal("opened without channel")
	}
	go r.publish(b)
	second, err := r.open(time.Second)
	if err != nil || a.calls != 1 || b.calls != 1 {
		t.Fatal("unexpected stream replay or route")
	}
	second.Close()
}

func TestGuestFilterBeforeChannelAllocation(t *testing.T) {
	for _, target := range []string{"claude.ai:443", "not-allowed.invalid:443", "claude.ai:80", "127.0.0.1:443"} {
		a, b := net.Pipe()
		request := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
		response := make(chan string, 1)
		go func() {
			defer b.Close()
			io.WriteString(b, request)
			buf, _ := io.ReadAll(b)
			response <- string(buf)
		}()
		filtered := permittedRequest(a, map[string]bool{"claude.ai": true})
		if target == "claude.ai:443" {
			if filtered == nil {
				t.Fatal("authorized request rejected")
			}
			buf := make([]byte, len(request))
			if _, err := io.ReadFull(filtered, buf); err != nil || string(buf) != request {
				t.Fatal("CONNECT not preserved")
			}
		} else if filtered != nil {
			t.Fatal("unexpected stream")
		}
		a.Close()
		if got := <-response; target != "claude.ai:443" && got != "HTTP/1.1 403 Forbidden\r\n\r\n" {
			t.Fatal("no refusal")
		}
	}
}

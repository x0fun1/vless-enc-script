package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func realCore(t *testing.T) string {
	t.Helper()
	x := os.Getenv("XRAY_BIN")
	if x == "" {
		t.Skip("set XRAY_BIN to run official Xray integration tests")
	}
	return x
}
func writeJSON(t *testing.T, value any) string {
	t.Helper()
	data, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(t.TempDir(), "config.json")
	if e = os.WriteFile(p, data, 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func unused(t *testing.T) int {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
func example(mode int) Node {
	n := Node{Mode: mode, Listen: "127.0.0.1", Port: 18080, Address: "127.0.0.1", Fingerprint: "chrome", Mux: 128}
	if mode == cdn || mode == reality {
		n.SNI = "www.example.org"
		n.Target = "www.example.org:443"
	}
	if mode == cdn {
		n.DNS = defaultDNS
	}
	return n
}
func TestOfficial(t *testing.T) {
	x := realCore(t)
	for mode := tcp; mode <= direct; mode++ {
		t.Run(strconv.Itoa(mode), func(t *testing.T) {
			n := example(mode)
			n.Port = unused(t)
			if err := n.generate(x, true); err != nil {
				t.Fatal(err)
			}
			server := n.server()
			if err := checkConfig(x, writeJSON(t, server)); err != nil {
				t.Fatal("server", err)
			}
			link, out := n.export()
			u, e := url.Parse(link)
			if e != nil {
				t.Fatal("URI")
			}
			q := u.Query()
			if q.Get("encryption") != n.Encryption || u.User.Username() != n.UUID || u.Host != n.endpoint() {
				t.Fatal("credentials")
			}
			if n.xhttp() && (q.Get("mode") != "packet-up" || q.Get("flow") != "" || out["mux"] != nil) {
				t.Fatal("XHTTP")
			}
			if mode == cdn && (q.Get("ech") != defaultDNS || q.Get("host") != n.SNI || u.Port() != "443") {
				t.Fatal("CDN")
			}
			if mode == direct && (q.Get("security") != "none" || q.Has("ech") || q.Has("sni") || q.Has("host")) {
				t.Fatal("direct")
			}
			if mode == reality && (q.Get("flow") == "" || q.Get("pqv") == "") {
				t.Fatal("REALITY")
			}
			client := object{"outbounds": []object{out}}
			if e := checkConfig(x, writeJSON(t, client)); e != nil {
				t.Fatal("client", e)
			}
			if mode == direct || mode == tcp {
				transfer(t, x, server, client)
			}
		})
	}
}
func transfer(t *testing.T, x string, s, c object) {
	echo, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		for {
			conn, e := echo.Accept()
			if e != nil {
				return
			}
			go func(a net.Conn) { defer a.Close(); io.Copy(a, a) }(conn)
		}
	}()
	// Only the test fixture may forward to the loopback echo server.
	s["outbounds"].([]object)[0]["settings"] = object{"firewall": []object{{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": echo.Addr().(*net.TCPAddr).Port}}}
	p := unused(t)
	c["inbounds"] = []object{{"listen": "127.0.0.1", "port": p, "protocol": "dokodemo-door", "settings": object{"address": "127.0.0.1", "port": echo.Addr().(*net.TCPAddr).Port, "network": "tcp"}}}
	for i, cfg := range []object{s, c} {
		cmd := exec.Command(x, "run", "-config", writeJSON(t, cfg))
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		port := []int{s["inbounds"].([]object)[0]["port"].(int), p}[i]
		deadline := time.Now().Add(10 * time.Second)
		for {
			probe, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
			if e == nil {
				probe.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatal(e)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	for i := 0; i < 2; i++ {
		conn, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 2*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(8 * time.Second))
		msg := bytes.Repeat([]byte("venc"), 8192)
		if _, e = conn.Write(msg); e != nil {
			t.Fatal(e)
		}
		resp := make([]byte, len(msg))
		if _, e = io.ReadFull(conn, resp); e != nil || !bytes.Equal(msg, resp) {
			t.Fatalf("round trip %d: %v", i, e)
		}
	}
}

package main

import (
	"errors"
	"io"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestBestIPv4(t *testing.T) {
	for _, tt := range []struct{ input, want string }{
		{"", ""},
		{":: ::1 0.0.0.0 127.0.0.1 169.254.1.1 fe80::1 ff02::1 224.0.0.1 255.255.255.255", ""},
		{"10.0.0.2 172.17.0.1", "10.0.0.2"},
		{"fd00::1 192.168.0.2", "192.168.0.2"},
		{"100.64.1.2 10.0.0.1 2001:db8::1", "100.64.1.2"},
		{"2001:db8::1 fd00::1 ::1", ""},
		{"2001:db8::1 10.0.0.1", "10.0.0.1"},
		{"10.0.0.1 198.51.100.1", "198.51.100.1"},
		{"2001:db8::1 203.0.113.20 198.51.100.1", "203.0.113.20"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
	} {
		var ips []netip.Addr
		for _, s := range strings.Fields(tt.input) {
			ips = append(ips, netip.MustParseAddr(s))
		}
		if got := bestIPv4(ips); got != tt.want {
			t.Errorf("%q got %q want %q", tt.input, got, tt.want)
		}
	}
}

func TestAddressEntry(t *testing.T) {
	for _, tt := range []struct{ def, input, want string }{
		{"192.0.2.3", "\n", "192.0.2.3"},
		{"2001:db8::2", "\n", "2001:db8::2"},
		{"10.0.0.4", "edge.example.com\n", "edge.example.com"},
		{"", "\nchange-me.invalid\n0.0.0.0\n999.0.0.1\nhttps://edge.example.com\nedge.example.com:443\n192.0.2.9\n", "192.0.2.9"},
	} {
		c := newConsole(strings.NewReader(tt.input), io.Discard, time.Second)
		got, err := c.address(tcp, tt.def)
		if err != nil || got != tt.want {
			t.Errorf("default %q, got %q %v", tt.def, got, err)
		}
	}
}

func TestMenuNavigation(t *testing.T) {
	for input, want := range map[string]error{
		"0\n":             leave,
		"\n9\n1\n22\n0\n": nil,
		"1\n1\n0\n0\n":    nil,
		"2\nn\n":          canceled,
		"3\nN\n":          canceled,
	} {
		c := newConsole(strings.NewReader(input), io.Discard, time.Second)
		if err := c.action(); !errors.Is(err, want) {
			t.Errorf("%q got %v", input, err)
		}
	}
	var out strings.Builder
	c := newConsole(strings.NewReader("3\nbad\n\nedge.example.org\n1\nhttp://example.com\nOFF\n1\nn\n"), &out, time.Second)
	if err := c.newNode(nil); !errors.Is(err, canceled) {
		t.Fatal(err)
	}
	for _, s := range []string{"1. Chrome\n2. Firefox\n3. Safari\n0. 返回", "回车   确认\nN / n  取消", "确认请直接按回车", "端口无效", "有效的 HTTPS", "客户端连接地址"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("missing %q", s)
		}
	}
}

func TestLegacyAddressAndCustomCDN(t *testing.T) {
	n := example(cdn)
	n.Address, n.SNI = "change-me.invalid", "change-me.invalid"
	n.UUID = "01234567-0000-0000-0000-000000000000"
	var out strings.Builder
	c := newConsole(strings.NewReader("edge.example.org\n\n\n\n"), &out, time.Second)
	c.show(n, false)
	if strings.Contains(out.String(), "change-me.invalid") {
		t.Fatal("placeholder displayed")
	}
	if err := c.custom(&n); err != nil || n.Address != "edge.example.org" || n.SNI != n.Address {
		t.Fatal("CDN customization", err)
	}
}

func TestOfficialManualIPv6(t *testing.T) {
	x := realCore(t)
	for _, mode := range []int{tcp, reality, cdn, direct} {
		n := example(mode)
		n.Address = "2001:db8::7"
		if mode == cdn {
			n.SNI = ""
		}
		if err := n.generate(x, false); err != nil {
			t.Fatal(mode, err)
		}
		if _, err := prepare(x, t.TempDir(), n); err != nil {
			t.Fatal(mode, err)
		}
		link, out := n.export()
		u, err := url.Parse(link)
		if err != nil || u.Hostname() != n.Address || out["settings"].(object)["address"] != n.Address {
			t.Fatal("IP export", mode)
		}
		if mode == cdn && (u.Query().Has("sni") || u.Query().Has("host") || u.Port() != "443") {
			t.Fatal("CDN must not use an IP as its published name")
		}
	}
}

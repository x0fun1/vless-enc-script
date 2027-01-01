package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfirm(t *testing.T) {
	for in, want := range map[string]error{"\n": nil, "n\n": canceled, " N \n": canceled, "1\nn\n": canceled, "": io.EOF, "1\n": io.EOF} {
		c := newConsole(strings.NewReader(in), io.Discard, time.Second)
		if e := c.confirm("操作"); !errors.Is(e, want) {
			t.Errorf("%q got %v", in, e)
		}
	}
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	if e := newConsole(r, io.Discard, 10*time.Millisecond).confirm("操作"); !errors.Is(e, idle) {
		t.Fatal(e)
	}
}
func TestCancelBeforeWriting(t *testing.T) {
	for _, s := range []string{"n\n", "1\nN\n", "3\n\nfoo.example\n1\nn\n", "4\n\nedge.example\nN\n"} {
		c := newConsole(strings.NewReader(s), io.Discard, time.Second)
		if e := c.newNode(nil); !errors.Is(e, canceled) {
			t.Errorf("cancel %q: %v", s, e)
		}
	}
}
func TestClientOptions(t *testing.T) {
	n := example(cdn)
	if e := newConsole(strings.NewReader("3\n"), io.Discard, time.Second).clientOptions(&n); e != nil || n.DNS != "" {
		t.Fatal("safari must disable ECH")
	}
	if e := newConsole(strings.NewReader("2\n\n"), io.Discard, time.Second).clientOptions(&n); e != nil || n.DNS != defaultDNS || n.Fingerprint != "firefox" {
		t.Fatal("firefox")
	}
	for _, s := range []string{"http://dns.test/", "https://u@host/dns-query", "https://dns.test/?q", "https://example.com:65536", "https://bad name/"} {
		if validDNS(s) {
			t.Fatal(s)
		}
	}
}
func TestRestore(t *testing.T) {
	root := t.TempDir()
	old := filepath.Join(root, "current")
	next := filepath.Join(root, "next")
	if e := os.WriteFile(old, []byte("old"), 0600); e != nil {
		t.Fatal(e)
	}
	calls := 0
	err := replaceFiles([]replacement{{old, []byte("new"), 0755}, {next, []byte("temp"), 0600}}, func() error {
		calls++
		data, _ := os.ReadFile(old)
		if calls == 1 {
			if string(data) != "new" || !exists(next) {
				t.Fatal("not staged")
			}
			return errors.New("startup failed")
		}
		if string(data) != "old" || exists(next) {
			t.Fatal("not restored")
		}
		return nil
	})
	if err == nil || calls != 2 {
		t.Fatal("rollback not executed")
	}
}
func TestOfficialLegacy(t *testing.T) {
	x := realCore(t)
	n := example(cdn)
	if e := n.generate(x, false); e != nil {
		t.Fatal(e)
	}
	link, _ := n.export()
	var old oldConfig
	old.Listen = "127.0.0.1:18080"
	old.Users = []string{n.UUID}
	old.Decryption = n.Decryption
	old.XHTTP = &struct {
		Path  string
		NoECH bool   `json:"no_ech"`
		DNS   string `json:"ech_dns"`
	}{Path: n.Path}
	restored, e := convert(old, strings.Replace(link, "doh.pub", "1.1.1.1", 1))
	if e != nil || restored.DNS != defaultDNS {
		t.Fatal("migration", e)
	}
	if v, _ := restored.export(); v != link {
		t.Fatal("unexpected change")
	}
	if _, e = convert(old, strings.Replace(link, n.UUID, "bad", 1)); e == nil {
		t.Fatal("wrong UUID")
	}
	root := t.TempDir()
	dir, e := prepare(x, root, n)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(dir, filepath.Join(root, n.ID())); e != nil {
		t.Fatal(e)
	}
	all, e := loadNodes(root)
	if e != nil || len(all) != 1 || all[0] != n {
		t.Fatal("storage", e)
	}
}
func TestOnlyExtractXray(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, s := range []string{"other", "xray"} {
		w, e := z.Create(s)
		if e != nil {
			t.Fatal(e)
		}
		io.WriteString(w, s)
	}
	if e := z.Close(); e != nil {
		t.Fatal(e)
	}
	content, e := extractCore(b.Bytes())
	if e != nil || string(content) != "xray" {
		t.Fatal(e)
	}
	if _, e = extractCore([]byte("bad")); e == nil {
		t.Fatal("invalid zip")
	}
}

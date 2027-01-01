package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMenuShortcut(t *testing.T) {
	root := t.TempDir()
	alias := filepath.Join(root, "VENC")
	tool := filepath.Join(root, "venc")
	for _, v := range []string{"previous", "updated"} {
		if err := atomic(tool, []byte(v), 0755); err != nil {
			t.Fatal(err)
		}
		if err := menuShortcut(alias, true); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(alias)
		if err != nil || string(data) != v {
			t.Fatal("shortcut did not follow install", err)
		}
	}
	if err := menuShortcut(alias, false); err != nil || exists(alias) || !exists(tool) {
		t.Fatal("remove", err)
	}
	if err := os.WriteFile(alias, []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	if menuShortcut(alias, true) == nil {
		t.Fatal("missing conflict warning")
	}
	if err := menuShortcut(alias, false); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(alias); err != nil || string(data) != "unrelated" {
		t.Fatal("unrelated command changed")
	}
}

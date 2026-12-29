package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPublicURL(t *testing.T) {
	for _, tt := range []struct{ public, host, port, want string }{
		{"https://ca.example.com/", "10.0.0.1", "443", "https://ca.example.com"},
		{"", "10.0.0.1", "443", "https://10.0.0.1"},
		{"", "10.0.0.1", "", "https://10.0.0.1"},
		{"", "10.0.0.1", "8443", "https://10.0.0.1:8443"},
		{"", "", "443", ""},
	} {
		if got := publicURL(tt.public, tt.host, tt.port); got != tt.want {
			t.Errorf("publicURL(%q, %q, %q) = %q, want %q", tt.public, tt.host, tt.port, got, tt.want)
		}
	}
}

func TestDefaultDBPassword(t *testing.T) {
	for url, want := range map[string]bool{
		"postgres://stepui:stepui_secret@postgres:5432/stepui":         true,
		"postgres://stepui:change-me-min-8-chars@postgres:5432/stepui": true,
		"postgres://stepui:@postgres:5432/stepui":                      true,
		"postgres://stepui:5f0c2a9b7d@postgres:5432/stepui":            false,
	} {
		if got := (&Config{DatabaseURL: url}).DefaultDBPassword(); got != want {
			t.Errorf("DefaultDBPassword(%s) = %v, want %v", url, got, want)
		}
	}
}

func TestEnsureSecretKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	own := &Config{SecretKey: "my own long and random secret key value"}
	if replaced, err := own.EnsureSecretKey(dir); replaced || err != nil || own.SecretKey != "my own long and random secret key value" {
		t.Fatalf("own key was replaced: %v", err)
	}

	first := &Config{SecretKey: "change-me-to-a-long-random-string-at-least-32-chars"}
	if replaced, err := first.EnsureSecretKey(dir); !replaced || err != nil || len(first.SecretKey) != 64 {
		t.Fatalf("published key is still used: %q, %v", first.SecretKey, err)
	}
	second := &Config{}
	if _, err := second.EnsureSecretKey(dir); err != nil || second.SecretKey != first.SecretKey {
		t.Fatalf("key changes after a restart, everyone is logged out: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "session_key")); err != nil {
		t.Fatal(err)
	}
}

package le

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDamagedAccountKeyIsNotReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.key")
	if _, err := loadOrCreateKey(path); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(path); err != nil {
		t.Fatalf("saved key is not readable: %v", err)
	}
	if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(path); err == nil {
		t.Fatal("damaged key was silently replaced with a new account")
	}
}

func TestRemoveFiles(t *testing.T) {
	root := t.TempDir()
	write := func(parts ...string) string {
		p := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key, crt := write("example.com", "private.key"), write("example.com", "certificate.crt")
	neighbour, account := write("example.org", "private.key"), write("account.key")

	if err := removeFiles(root, "example.com"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{key, crt, filepath.Dir(key)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s is still on disk", p)
		}
	}
	// "account.key" похож на домен, но это ключ аккаунта Let's Encrypt.
	for _, domain := range []string{"", ".", "..", "../" + filepath.Base(root), `..\x`, "account.key", "missing.com"} {
		if err := removeFiles(root, domain); err != nil {
			t.Errorf("%q: %v", domain, err)
		}
	}
	for _, p := range []string{neighbour, account} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("foreign file is deleted: %s", p)
		}
	}
}

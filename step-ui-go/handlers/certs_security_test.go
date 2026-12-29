package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"database/sql/driver"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"step-ui/models"
)

// ─── Заглушка базы: отдаёт один сертификат с id=1 и запоминает запросы ───────

type fakeDB struct {
	cert     *models.Certificate
	row      func(q string) []driver.Value // ответ на остальные запросы, может быть nil
	affected func(q string) int64          // сколько строк изменил запрос, по умолчанию 1
	mu       sync.Mutex
	queries  []string
}

func (f *fakeDB) Connect(context.Context) (driver.Conn, error) { return fakeConn{f}, nil }
func (f *fakeDB) Driver() driver.Driver                        { return nil }

func (f *fakeDB) record(q string, args []driver.NamedValue) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range args {
		q += fmt.Sprintf(" |%v", a.Value)
	}
	f.queries = append(f.queries, q)
}

func (f *fakeDB) forget() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = nil
}

func (f *fakeDB) saw(fragment string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, q := range f.queries {
		if strings.Contains(q, fragment) {
			return true
		}
	}
	return false
}

type fakeConn struct{ f *fakeDB }

func (fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (fakeConn) Close() error                        { return nil }
func (fakeConn) Begin() (driver.Tx, error)           { return fakeTx{}, nil }

type fakeTx struct{}

func (fakeTx) Commit() error   { return nil }
func (fakeTx) Rollback() error { return nil }

func (c fakeConn) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.f.record(q, args)
	if c.f.affected != nil {
		return driver.RowsAffected(c.f.affected(q)), nil
	}
	return driver.RowsAffected(1), nil
}

func (c fakeConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.f.record(q, args)
	if x := c.f.cert; x != nil && strings.Contains(q, "FROM certificates WHERE id=$1") {
		return &fakeRows{row: []driver.Value{int64(1), x.Name, x.Domain, x.CertPath, x.KeyPath, nil, nil, x.Serial, x.Status, "EC", nil}}, nil
	}
	if c.f.row != nil {
		return &fakeRows{row: c.f.row(q)}, nil
	}
	return &fakeRows{}, nil
}

type fakeRows struct{ row []driver.Value }

func (r *fakeRows) Columns() []string { return make([]string, len(r.row)) }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.row == nil {
		return io.EOF
	}
	copy(dest, r.row)
	r.row = nil
	return nil
}

// ─── Стенд: каталог сертификатов и рядом "секреты CA" ────────────────────────

const caSecret = "TOP-SECRET-CA-KEY"

type stand struct {
	h                   *Handler
	db                  *fakeDB
	crt, key, secretKey string
	ca                  *testCA
	caConfig            string
}

func (s *stand) siteCert() *models.Certificate {
	return &models.Certificate{Name: "site", Domain: "site.local", CertPath: s.crt, KeyPath: s.key, Serial: "42", Status: "active"}
}

func newStand(t *testing.T) *stand {
	t.Helper()
	root := t.TempDir()
	certs := filepath.Join(root, "certs")
	write := func(path, content string) string {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	s := &stand{h: newTestHandler(), db: &fakeDB{}}
	ca := newTestCA(t, "root")
	leaf := ca.issue(t, 42, 48*time.Hour)
	s.ca = ca
	s.crt = write(filepath.Join(certs, "site", "certificate.crt"), leaf.crt)
	s.key = write(filepath.Join(certs, "site", "private.key"), leaf.key)
	s.h.cfg.RootCert = write(filepath.Join(root, "home", "certs", "root_ca.crt"), ca.pem())
	write(filepath.Join(root, "home", "certs", "intermediate_ca.crt"), ca.pem())
	s.caConfig = filepath.Join(root, "home", "config", "ca.json")
	write(s.caConfig, `{"crl": {"enabled": true}}`)
	s.db.cert = s.siteCert()
	s.secretKey = write(filepath.Join(root, "secrets", "root_ca_key"), caSecret)
	s.h.cfg.CertsDir = certs
	s.h.cfg.UploadDir = filepath.Join(root, "uploads")
	s.h.db = sql.OpenDB(s.db)
	real := runStep
	runStep = func(time.Duration, ...string) (string, error) { return "", errors.New("step must not be called") }
	t.Cleanup(func() { runStep = real; s.h.db.Close() })
	loadTestTemplates(t, s.h)
	return s
}

// testCA выпускает сертификаты вместо настоящего step-ca.
type testCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	crlURLs []string
}

type testLeaf struct{ crt, key string }

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, crlURLs: []string{"http://ca.local/1.0/crl"}}
}

func (ca *testCA) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

func (ca *testCA) issue(t *testing.T, serial int64, ttl time.Duration) testLeaf {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "site.local"},
		DNSNames: []string{"site.local", "www.site.local"}, IPAddresses: []net.IP{net.IPv4(10, 0, 0, 7)},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(ttl),
		CRLDistributionPoints: ca.crlURLs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return testLeaf{
		crt: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		key: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
	}
}
func loadTestTemplates(t *testing.T, h *Handler) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(".."); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	*h = *New(h.db, h.cfg, h.store)
}

// do выполняет запрос через маршруты с готовой сессией; form == nil — без токена CSRF.
func (s *stand) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	body := ""
	if form != nil {
		form.Set("csrf_token", "tok")
		body = form.Encode()
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sess, _ := s.h.store.Get(r, "step-ui")
	sess.Values["csrf_token"] = "tok"

	mux := chi.NewRouter()
	mux.Post("/import", s.h.ImportPost)
	mux.Post("/renew/{id}", s.h.Renew)
	mux.Post("/revoke/{id}", s.h.Revoke)
	mux.Get("/download/cert/{id}", s.h.DownloadCert)
	mux.Get("/download/key/{id}", s.h.DownloadKey)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

// flash возвращает сообщение, которое пользователь увидит после редиректа.
func (s *stand) flash(w *httptest.ResponseRecorder) string {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range w.Result().Cookies() {
		r.AddCookie(c)
	}
	var out []string
	for _, m := range s.h.popFlash(httptest.NewRecorder(), r) {
		out = append(out, m.Type+": "+m.Text)
	}
	return strings.Join(out, "\n")
}

// ─── Тесты ───────────────────────────────────────────────────────────────────

func TestImportManualAcceptsOnlyCertsDir(t *testing.T) {
	s := newStand(t)
	certs := s.h.cfg.CertsDir
	traversal := certs + string(filepath.Separator) + filepath.Join("..", "secrets", "root_ca_key")

	tests := []struct {
		name, cert, key string
		imported        bool
	}{
		{"both files inside", s.crt, s.key, true},
		{"no key", s.crt, "", true},
		{"key outside", s.crt, s.secretKey, false},
		{"key outside via ..", s.crt, traversal, false},
		{"certificate outside", s.secretKey, s.key, false},
		{"directory instead of key", s.crt, filepath.Dir(s.key), false},
		{"not a certificate", s.key, "", false},
	}
	link := filepath.Join(certs, "site", "link.key")
	if err := os.Symlink(s.secretKey, link); err == nil {
		tests = append(tests, struct {
			name, cert, key string
			imported        bool
		}{"key is a symlink to the outside", s.crt, link, false})
	} else {
		t.Logf("symlink case skipped: %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.db.forget()
			w := s.do(http.MethodPost, "/import", url.Values{
				"action": {"manual"}, "name": {"x"}, "domain": {"x"}, "cert_path": {tt.cert}, "key_path": {tt.key},
			})
			if got := s.db.saw("INSERT INTO certificates"); got != tt.imported {
				t.Fatalf("imported=%v, want %v (status %d)", got, tt.imported, w.Code)
			}
			if !tt.imported && !strings.Contains(w.Body.String(), "alert-err") {
				t.Fatal("user got no error message")
			}
		})
	}
}

func TestServerPathAddsLeadingSlash(t *testing.T) {
	for in, want := range map[string]string{
		"opt/step-ui/certs/a/private.key": "/opt/step-ui/certs/a/private.key",
		"/opt/step-ui/certs/a":            "/opt/step-ui/certs/a",
		"":                                "",
	} {
		if got := serverPath(in); got != want {
			t.Errorf("serverPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// Запись с чужим путём могла появиться в базе ещё до исправления импорта.
func TestDownloadRefusesPathsOutsideCertsDir(t *testing.T) {
	s := newStand(t)

	s.db.cert = &models.Certificate{Name: "evil", CertPath: s.secretKey, KeyPath: s.secretKey}
	for _, path := range []string{"/download/key/1", "/download/cert/1"} {
		w := s.do(http.MethodGet, path, nil)
		if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), caSecret) {
			t.Fatalf("%s leaked a file outside the certs dir: status %d", path, w.Code)
		}
	}

	s.db.cert = &models.Certificate{Name: "site", CertPath: s.crt, KeyPath: s.key}
	if w := s.do(http.MethodGet, "/download/key/1", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "EC PRIVATE KEY") {
		t.Fatalf("legitimate key download broken: status %d", w.Code)
	}
}

func TestRenewAndRevokeRequireCSRF(t *testing.T) {
	for _, path := range []string{"/renew/1", "/revoke/1"} {
		s := newStand(t) // общий стенд нельзя: в него пишут фоновые уведомления прошлого шага
		if w := s.do(http.MethodGet, path, nil); w.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: status %d, want 405", path, w.Code)
		}
		if w := s.do(http.MethodPost, path, nil); w.Code != http.StatusSeeOther {
			t.Errorf("POST %s without token: status %d, want redirect", path, w.Code)
		}
		if s.db.saw("certificates") {
			t.Errorf("POST %s without token reached the certificate", path)
		}
		if s.do(http.MethodPost, path, url.Values{}); !s.db.saw("FROM certificates WHERE id=$1") {
			t.Errorf("POST %s with a valid token was rejected", path)
		}
	}
}

func TestRenewRefusesPathsOutsideCertsDir(t *testing.T) {
	s := newStand(t)
	s.db.cert = &models.Certificate{Name: "evil", Domain: "x", CertPath: s.crt, KeyPath: s.secretKey}
	s.do(http.MethodPost, "/renew/1", url.Values{})
	if s.db.saw("INSERT INTO cert_history") {
		t.Fatal("renew ran for a path outside the certs dir")
	}
	if b, _ := os.ReadFile(s.secretKey); string(b) != caSecret {
		t.Fatal("file outside the certs dir was overwritten")
	}
}

func TestCertificateActionsArePostForms(t *testing.T) {
	s := newStand(t)
	for _, page := range []string{"certificates", "dashboard"} {
		w := httptest.NewRecorder()
		s.h.render(w, page, map[string]interface{}{
			"Session":   &models.SessionInfo{UserID: 1, Username: "a", Role: "admin"},
			"CSRFToken": "tok", "ActivePage": "certs",
			"Certs":    []*models.Certificate{{ID: 1, Name: `a"b`, Domain: "d", Status: "active"}},
			"Activity": map[string]map[string]int{"24h": {}, "7d": {}, "30d": {}},
			"Total":    1, "OkC": 1, "WarnC": 0, "ExpC": 0, "AllCerts": 1, "LECerts": 0, "UsersCount": 1,
		})
		html := w.Body.String()
		if !strings.Contains(html, "</html>") {
			t.Fatalf("%s: page was not rendered completely", page)
		}
		if !strings.Contains(html, `method="POST" action="/renew/1"`) || !strings.Contains(html, `name="csrf_token" value="tok"`) {
			t.Errorf("%s: renew is not a POST form with a CSRF token", page)
		}
		if strings.Contains(html, `href="/renew/`) || strings.Contains(html, `href="/revoke/`) {
			t.Errorf("%s: action is still available as a plain link", page)
		}
	}
}

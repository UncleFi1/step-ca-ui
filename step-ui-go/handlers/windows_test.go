package handlers

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	appdb "step-ui/db"
	"step-ui/models"
)

// ─── База в памяти: понимает только запросы этой страницы ────────────────────

type winDB struct {
	mu       sync.Mutex
	codes    map[string]*models.WinCode
	machines map[string]*models.WinMachine // по имени
	certs    []*models.Certificate
	history  []string
	reports  []string
	lostCert bool // записи в общий список не сохраняются
	webhook  string
}

func (d *winDB) Connect(context.Context) (driver.Conn, error) { return winConn{d}, nil }
func (d *winDB) Driver() driver.Driver                        { return nil }

type winConn struct{ d *winDB }

func (winConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (winConn) Close() error                        { return nil }
func (winConn) Begin() (driver.Tx, error)           { return fakeTx{}, nil }

func (c winConn) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	d := c.d
	d.mu.Lock()
	defer d.mu.Unlock()
	str := func(i int) string { s, _ := args[i].Value.(string); return s }
	byID := func() *models.WinMachine {
		for _, m := range d.machines {
			if m.ID == str(0) {
				return m
			}
		}
		return &models.WinMachine{}
	}
	switch {
	case strings.HasPrefix(q, "INSERT INTO win_codes"):
		d.codes[str(0)] = &models.WinCode{ID: str(0), Secret: str(1), CreatedBy: str(2), ExpiresAt: args[3].Value.(time.Time)}
	case strings.HasPrefix(q, "INSERT INTO win_machines"):
		m := d.machines[str(1)]
		if m == nil {
			m = &models.WinMachine{ID: str(0), Name: str(1), Status: appdb.WinWaiting}
			d.machines[str(1)] = m
		}
		if m.Status == appdb.WinBlocked && (!args[7].Value.(bool) || m.Serial+m.NextSerial != "") {
			return driver.RowsAffected(0), nil
		}
		m.ExtraNames, m.CertHours, m.RDP, m.IISSite, m.CodeID = str(2), int(args[3].Value.(int64)), args[4].Value.(bool), str(5), str(6)
		m.CodeKey = ""
		if m.Status == appdb.WinBlocked {
			m.Status, m.LastError = appdb.WinWaiting, ""
		}
	case strings.Contains(q, "SET next_serial=$2"):
		m := byID()
		m.NextSerial, m.NextPEM, m.CodeKey = str(1), str(2), ""
		if m.CodeID == str(4) {
			m.CodeKey = str(3)
		}
	case strings.Contains(q, "SET status='active',serial=next_serial"):
		if m := byID(); m.NextSerial == str(1) && m.Status != appdb.WinBlocked {
			exp := args[2].Value.(time.Time)
			if m.CodeKey != "" {
				m.CodeID = ""
			}
			m.Status, m.Serial, m.CertPEM, m.NextSerial, m.NextPEM, m.CodeKey, m.ExpiresAt = appdb.WinActive, m.NextSerial, m.NextPEM, "", "", "", &exp
		}
	case strings.Contains(q, "SET last_seen=NOW()"):
		m, now := byID(), time.Now()
		m.LastSeen, m.LastIP, m.OS, m.LastError = &now, str(1), str(2), str(3)
		d.reports = append(d.reports, str(3))
	case strings.Contains(q, "SET status='blocked'"):
		m := byID()
		m.Status, m.CodeID, m.CodeKey = appdb.WinBlocked, "", ""
	case strings.Contains(q, "SET serial='',cert_pem=''"):
		m := byID()
		m.Serial, m.CertPEM, m.NextSerial, m.NextPEM, m.ExpiresAt = "", "", "", "", nil
	case strings.HasPrefix(q, "DELETE FROM win_machines"):
		delete(d.machines, byID().Name)
	case strings.HasPrefix(q, "INSERT INTO certificates"):
		if d.lostCert {
			return nil, errors.New("disk is full")
		}
		for _, x := range d.certs {
			if x.Serial == str(6) {
				x.Name = str(0)
				return driver.RowsAffected(1), nil
			}
		}
		exp := args[5].Value.(time.Time)
		d.certs = append(d.certs, &models.Certificate{ID: len(d.certs) + 1, Name: str(0), Domain: str(1), CertPath: str(2), KeyPath: str(3),
			ExpiresAt: &exp, Serial: str(6), Status: appdb.CertActive, KeyType: str(7)})
	case strings.Contains(q, "SET status='replaced'"):
		for _, x := range d.certs {
			if x.CertPath == str(0) && x.Serial != str(1) && x.Status == appdb.CertActive {
				x.Status = appdb.CertReplaced
			}
		}
	case strings.HasPrefix(q, "UPDATE certificates SET status=$1 WHERE id=$2"):
		d.certs[args[1].Value.(int64)-1].Status = str(0)
	case strings.HasPrefix(q, "INSERT INTO cert_history"):
		d.history = append(d.history, str(0)+" "+str(1)+" "+str(3))
	}
	return driver.RowsAffected(1), nil
}

func (c winConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	d := c.d
	d.mu.Lock()
	defer d.mu.Unlock()
	when := func(t *time.Time) driver.Value {
		if t == nil {
			return nil
		}
		return *t
	}
	arg := ""
	if len(args) > 0 {
		arg, _ = args[0].Value.(string)
	}
	out := &winRows{}
	switch {
	case strings.Contains(q, "FROM win_codes"):
		if c := d.codes[arg]; c != nil && c.ExpiresAt.After(time.Now()) {
			out.rows = append(out.rows, []driver.Value{c.ID, c.Secret, c.CreatedBy, c.ExpiresAt})
		}
	case strings.Contains(q, "FROM win_machines"):
		for _, m := range d.machines {
			if len(args) == 0 || strings.HasSuffix(q, "id=$1") && m.ID == arg || strings.HasSuffix(q, "name=$1") && m.Name == arg {
				out.rows = append(out.rows, []driver.Value{m.ID, m.Name, m.ExtraNames, m.Status, int64(m.CertHours), m.RDP, m.IISSite, m.CodeID, m.CodeKey,
					m.Serial, m.CertPEM, m.NextSerial, m.NextPEM, when(m.ExpiresAt), when(m.LastSeen), m.LastIP, m.OS, m.LastError})
			}
		}
	case strings.Contains(q, "FROM notification_settings"):
		out.rows = append(out.rows, []driver.Value{int64(1), true, d.webhook, true, int64(30), true, true, false, "", int64(0), "", "", "", "", time.Now()})
	case strings.Contains(q, "FROM notification_log"):
		out.rows = append(out.rows, []driver.Value{false})
	case strings.Contains(q, "FROM certificates"):
		for _, x := range d.certs {
			if strings.Contains(q, "WHERE status=$1") && x.Status == arg || strings.Contains(q, "serial=$1") && x.Serial == arg ||
				strings.Contains(q, "status='active'") && x.CertPath == arg && x.Status == appdb.CertActive ||
				strings.Contains(q, "status<>'revoked'") && x.CertPath == arg && x.Status != appdb.CertRevoked && x.ExpiresAt.After(time.Now()) {
				out.rows = append(out.rows, []driver.Value{int64(x.ID), x.Name, x.Domain, x.CertPath, x.KeyPath, nil, when(x.ExpiresAt), x.Serial, x.Status, x.KeyType, nil})
			}
		}
	}
	return out, nil
}

type winRows struct{ rows [][]driver.Value }

func (r *winRows) Columns() []string {
	if len(r.rows) == 0 {
		return nil
	}
	return make([]string, len(r.rows[0]))
}
func (r *winRows) Close() error { return nil }
func (r *winRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

// ─── Стенд ───────────────────────────────────────────────────────────────────

type winStand struct {
	*stand
	t       *testing.T
	db      *winDB
	srv     *httptest.Server
	revoked []string
	ttl     time.Duration // срок, с которым выпускает CA; 0 — как попросили
	signed  int
	caDown  bool
	age     time.Duration // насколько раньше CA якобы выпустил сертификат
	onSign  func()        // что происходит, пока CA подписывает запрос
}

func newWinStand(t *testing.T) *winStand {
	s := &winStand{stand: newStand(t), t: t, db: &winDB{codes: map[string]*models.WinCode{}, machines: map[string]*models.WinMachine{}}}
	s.h.db.Close()
	s.h.db = sql.OpenDB(s.db)
	s.h.cfg.SecretKey = "test-secret-key"
	winRL.Clear("127.0.0.1")
	winRL.Clear("192.0.2.1")
	useStep(func(args string) (string, error) {
		switch {
		case s.caDown:
			return "", errors.New("connection refused")
		case strings.HasPrefix(args, "ca sign "):
			f := strings.Fields(args)
			return "", s.sign(f[len(f)-2], f[len(f)-1], f[slices.Index(f, "--not-after")+1])
		case strings.HasPrefix(args, "ca token --revoke"):
			return "TOKEN\n", nil
		case strings.HasPrefix(args, "ca revoke"):
			f := strings.Fields(args)
			s.revoked = append(s.revoked, f[len(f)-1])
			return "", nil
		}
		return "", errors.New("unexpected: step " + args)
	})
	mux := chi.NewRouter()
	mux.Use(func(next http.Handler) http.Handler { // как middleware.ClientIP
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				r.RemoteAddr = host
			}
			next.ServeHTTP(w, r)
		})
	})
	mux.Post("/api/windows/nonce", s.h.WindowsNonce)
	mux.Post("/api/windows/enroll", s.h.WindowsEnroll)
	mux.Post("/api/windows/renew", s.h.WindowsRenew)
	mux.Post("/api/windows/report", s.h.WindowsReport)
	s.srv = httptest.NewTLSServer(mux)
	t.Cleanup(s.srv.Close)
	s.h.cfg.PublicURL = s.srv.URL
	s.h.cfg.SSLCert = filepath.Join(t.TempDir(), "ui.crt")
	if err := os.WriteFile(s.h.cfg.SSLCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

// sign выпускает сертификат по запросу, как step-ca: имена берёт из запроса.
func (s *winStand) sign(in, out, duration string) error {
	raw, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(raw)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return err
	}
	ttl := s.ttl
	if ttl == 0 {
		if ttl, err = time.ParseDuration(duration); err != nil {
			return err
		}
	}
	if s.onSign != nil {
		s.onSign()
	}
	s.signed++
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(1000 + s.signed)), Subject: pkix.Name{CommonName: csr.Subject.CommonName},
		DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses, NotBefore: now.Add(-time.Minute - s.age), NotAfter: now.Add(ttl),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ttl < 0 {
		tpl.NotBefore = tpl.NotAfter.Add(-24 * time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, s.ca.cert, csr.PublicKey, s.ca.key)
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), s.ca.pem()...), 0o600)
}

func (s *winStand) add(list string) *models.WinCode {
	s.t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/windows", strings.NewReader(url.Values{
		"machines": {list}, "duration": {"8760h"}, "code_ttl": {"24h"}, "rdp": {"on"}, "iis": {"on"}, "iis_site": {"Default Web Site"},
	}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sess, _ := s.h.store.Get(r, "step-ui")
	sess.Values["username"], sess.Values["role"] = "admin", "admin"
	before := len(s.db.codes)
	if _, _, err := s.h.addWinMachines(r); err != nil {
		s.t.Fatalf("add: %v", err)
	}
	if len(s.db.codes) != before+1 {
		s.t.Fatal("no code was created")
	}
	for _, m := range s.db.machines {
		if strings.HasPrefix(strings.ToLower(list), m.Name) {
			return s.db.codes[m.CodeID]
		}
	}
	s.t.Fatal("machine is not saved")
	return nil
}

func (s *winStand) post(action string, body any) (int, map[string]any) {
	s.t.Helper()
	raw, _ := json.Marshal(body)
	resp, err := s.srv.Client().Post(s.srv.URL+"/api/windows/"+action, "application/json", bytes.NewReader(raw))
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		s.t.Fatal(err)
	}
	return resp.StatusCode, out
}

func (s *winStand) nonce() string {
	_, a := s.post("nonce", struct{}{})
	return a["nonce"].(string)
}

func winKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func winCSR(t *testing.T, key crypto.Signer, names ...string) string {
	t.Helper()
	tpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	return winCSRFrom(t, key, tpl)
}

func winCSRFrom(t *testing.T, key crypto.Signer, tpl *x509.CertificateRequest) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func (s *winStand) enroll(code *models.WinCode, name, csr string) (int, map[string]any) {
	s.t.Helper()
	return s.post("enroll", s.enrollReq(code, name, csr))
}

func (s *winStand) enrollReq(code *models.WinCode, name, csr string) winEnrollReq {
	secret, _ := hex.DecodeString(code.Secret)
	nonce := s.nonce()
	return winEnrollReq{Code: code.ID, Name: name, CSR: csr, Nonce: nonce, MAC: winMAC(secret, winMessage("enroll", name, nonce, csr))}
}

func (s *winStand) signedReq(kind string, key *rsa.PrivateKey, machine, serial, data string) winSignedReq {
	s.t.Helper()
	nonce := s.nonce()
	sum := sha256.Sum256([]byte(winMessage(kind, machine, serial, nonce, data)))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		s.t.Fatal(err)
	}
	return winSignedReq{Machine: machine, Serial: serial, Nonce: nonce, Data: data, Sig: base64.StdEncoding.EncodeToString(sig)}
}

const winReportOK = `{"os":"Windows Server 2022","error":""}`

// install проходит путь машины от запуска скрипта до первого отчёта.
func (s *winStand) install(name string) (*models.WinMachine, *rsa.PrivateKey) {
	s.t.Helper()
	code, key := s.add(name), winKey(s.t)
	short, _, _ := strings.Cut(name, ".")
	status, a := s.enroll(code, name, winCSR(s.t, key, name, short))
	if status != http.StatusOK {
		s.t.Fatalf("enroll: %d %v", status, a)
	}
	if status, a = s.post("report", s.signedReq("report", key, a["machine"].(string), a["serial"].(string), winReportOK)); status != http.StatusOK || a["renew"] != false {
		s.t.Fatalf("report: %d %v", status, a)
	}
	return s.db.machines[name], key
}

// ─── Проверки ────────────────────────────────────────────────────────────────

func TestWindowsEnrollment(t *testing.T) {
	s := newWinStand(t)
	code, key := s.add("SRV01.Company.local; portal.company.local 192.168.1.20\nsrv02.company.local"), winKey(t)
	names := []string{"srv01.company.local", "srv01", "portal.company.local", "192.168.1.20"}

	status, a := s.enroll(code, "srv01.company.local", "")
	if status != http.StatusOK || len(a["names"].([]any)) != len(names) || a["cert"] != "" || s.signed != 0 {
		t.Fatalf("names: %d %v", status, a)
	}
	csr := winCSR(t, key, names...)
	status, a = s.enroll(code, "SRV01.company.local", csr)
	if status != http.StatusOK || a["rdp"] != true || a["iisSite"] != "Default Web Site" {
		t.Fatalf("enroll: %d %v", status, a)
	}
	der, _ := base64.StdEncoding.DecodeString(a["cert"].(string))
	cert, err := x509.ParseCertificate(der)
	if err != nil || !slices.Equal(certNames(cert), sortedNames(names)) || !publicKeysEqual(cert.PublicKey, &key.PublicKey) {
		t.Fatalf("certificate does not match the request: %v %v", err, cert)
	}
	m := s.db.machines["srv01.company.local"]
	if m.Status != appdb.WinWaiting || m.NextSerial != a["serial"] {
		t.Fatalf("certificate counts as installed before the machine said so: %+v", m)
	}

	// Ответ потерялся: тот же ключ получает тот же сертификат, другой — отказ.
	if status, b := s.enroll(code, "srv01.company.local", csr); status != http.StatusOK || b["serial"] != a["serial"] || s.signed != 1 {
		t.Fatalf("retry: %d %v, signed %d", status, b, s.signed)
	}
	if status, _ := s.enroll(code, "srv01.company.local", winCSR(t, winKey(t), names...)); status != http.StatusForbidden || s.signed != 1 {
		t.Fatalf("second key got a certificate by the same code: %d", status)
	}

	report := s.signedReq("report", key, m.ID, m.NextSerial, `{"os":"Windows Server 2022","error":"IIS: нет сайта"}`)
	if status, b := s.post("report", report); status != http.StatusOK || b["renew"] != false {
		t.Fatalf("report: %d %v", status, b)
	}
	if m.Status != appdb.WinActive || m.Serial != a["serial"] || m.NextSerial != "" || m.CodeID != "" || m.LastError != "IIS: нет сайта" || m.LastIP != "127.0.0.1" {
		t.Fatalf("state after the report: %+v", m)
	}
	if status, _ := s.post("report", report); status != http.StatusConflict {
		t.Fatalf("the same signed request was accepted twice: %d", status)
	}
	if status, _ := s.enroll(code, "srv01.company.local", csr); status != http.StatusForbidden {
		t.Fatalf("the code still works after installation: %d", status)
	}
	if c := s.db.certs[0]; c.KeyPath != "" || c.Name != "srv01.company.local" || !strings.HasPrefix(c.CertPath, s.h.cfg.CertsDir) {
		t.Fatalf("common list: %+v", c)
	}
	if other := s.db.machines["srv02.company.local"]; other.CodeID != code.ID {
		t.Fatal("the code stopped working for the other machine")
	}
}

func TestWindowsEnrollmentRefusals(t *testing.T) {
	s := newWinStand(t)
	code, key := s.add("srv01.company.local"), winKey(t)
	good := winCSR(t, key, "srv01.company.local", "srv01")
	uri, _ := url.Parse("tag:microsoft.com,2022-09-14:sid:S-1-5-21-1-2-3-500")
	base := x509.CertificateRequest{Subject: pkix.Name{CommonName: "srv01.company.local"}, DNSNames: []string{"srv01.company.local", "srv01"}}
	with := func(change func(*x509.CertificateRequest)) string {
		c := base
		change(&c)
		return winCSRFrom(t, key, &c)
	}
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)

	for name, csr := range map[string]string{
		"extra name":     winCSR(t, key, "srv01.company.local", "srv01", "dc01.company.local"),
		"other machine":  winCSR(t, key, "dc01.company.local", "dc01"),
		"missing name":   winCSR(t, key, "srv01.company.local"),
		"SID in a URI":   with(func(c *x509.CertificateRequest) { c.URIs = []*url.URL{uri} }),
		"e-mail":         with(func(c *x509.CertificateRequest) { c.EmailAddresses = []string{"admin@company.local"} }),
		"IP address":     with(func(c *x509.CertificateRequest) { c.IPAddresses = []net.IP{net.IPv4(10, 0, 0, 1)} }),
		"more subject":   with(func(c *x509.CertificateRequest) { c.Subject.Organization = []string{"Company"} }),
		"other CN":       with(func(c *x509.CertificateRequest) { c.Subject.CommonName = "srv01" }),
		"weak key":       winCSR(t, weak, "srv01.company.local", "srv01"),
		"EC key":         winCSR(t, s.ca.key, "srv01.company.local", "srv01"),
		"not a request":  base64.StdEncoding.EncodeToString([]byte("hello")),
		"not base64":     "%%%",
		"broken signing": base64.StdEncoding.EncodeToString(func() []byte { raw, _ := base64.StdEncoding.DecodeString(good); raw[len(raw)-1] ^= 1; return raw }()),
	} {
		if status, a := s.enroll(code, "srv01.company.local", csr); status != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, status, a)
		}
	}

	if status, _ := s.enroll(code, "srv99.company.local", good); status != http.StatusForbidden {
		t.Errorf("machine outside the list: %d", status)
	}
	stranger := *code
	stranger.Secret = strings.Repeat("ab", 32)
	if status, _ := s.enroll(&stranger, "srv01.company.local", good); status != http.StatusUnauthorized {
		t.Errorf("wrong secret: %d", status)
	}
	req := s.enrollReq(code, "srv01.company.local", good)
	req.Name = "srv02.company.local"
	if status, _ := s.post("enroll", req); status != http.StatusUnauthorized {
		t.Errorf("changed name: %d", status)
	}
	req = s.enrollReq(code, "srv01.company.local", good)
	req.Nonce = "99999999999." + strings.Repeat("a", 32) + "." + strings.Repeat("b", 64)
	if status, _ := s.post("enroll", req); status != http.StatusUnauthorized {
		t.Errorf("forged nonce: %d", status)
	}
	if n := s.h.newNonce(time.Now().Add(-winNonceTTL - time.Second)); s.h.nonceOK(n, time.Now()) {
		t.Error("expired nonce is accepted")
	}
	s.db.codes[code.ID].ExpiresAt = time.Now().Add(-time.Second)
	if status, _ := s.enroll(code, "srv01.company.local", good); status != http.StatusUnauthorized {
		t.Errorf("expired code: %d", status)
	}
	if s.signed != 0 {
		t.Fatalf("CA was asked for %d certificates", s.signed)
	}
}

func TestWindowsGuessingIsLimited(t *testing.T) {
	s := newWinStand(t)
	defer winRL.Clear("127.0.0.1")
	code := s.add("srv01.company.local")
	bad := *code
	bad.Secret = strings.Repeat("cd", 32)
	for range 30 {
		s.enroll(&bad, "srv01.company.local", "")
	}
	if status, _ := s.post("enroll", winEnrollReq{}); status != http.StatusTooManyRequests {
		t.Fatalf("status %d after 30 wrong requests", status)
	}
	// Остальные машины за тем же адресом от этого не страдают.
	s.install("srv02.company.local")
}

// Огромный ключ проверялся бы долго, и всё это время ждали бы остальные.
type hugeKey struct{ pub rsa.PublicKey }

func (k hugeKey) Public() crypto.PublicKey { return &k.pub }
func (k hugeKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return bytes.Repeat([]byte{7}, k.pub.Size()), nil
}

func TestWindowsHugeKeyIsRefusedAtOnce(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), 180000)
	key := hugeKey{rsa.PublicKey{N: n.Add(n, big.NewInt(1)), E: 1<<31 - 1}}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "srv01.company.local"}}, key)
	if err != nil {
		t.Skip(err)
	}
	start := time.Now()
	_, err = parseWinCSR(base64.StdEncoding.EncodeToString(der), []string{"srv01.company.local"})
	if err == nil || !strings.Contains(err.Error(), "нужен ключ RSA") || time.Since(start) > 300*time.Millisecond {
		t.Fatalf("%v after %s", err, time.Since(start))
	}
}

func TestWindowsRequestsCannotForgeLog(t *testing.T) {
	s := newWinStand(t)
	code := s.add("srv01.company.local")
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	if status, _ := s.enroll(code, "x\n2026/12/30 12:00:00 security: forged "+strings.Repeat("a", 5000), ""); status != http.StatusForbidden {
		t.Errorf("status %d", status)
	}
	if text := out.String(); strings.Contains(text, "\n2026/12/30 12:00:00 security: forged") || len(text) > 1500 {
		t.Errorf("log: %.300q, %d bytes", text, len(text))
	}
	for name, req := range map[string]any{"enroll": winEnrollReq{Code: "\x00"}, "renew": winSignedReq{Machine: "\x00"}, "report": winSignedReq{Machine: "x"}} {
		if status, _ := s.post(name, req); status != http.StatusUnauthorized {
			t.Errorf("%s: malformed id reached the database: %d", name, status)
		}
	}
}

func TestWindowsRenewal(t *testing.T) {
	s := newWinStand(t)
	m, key := s.install("srv01.company.local")
	first := m.Serial
	next := winKey(t)
	csr := winCSR(t, next, "srv01.company.local", "srv01")
	if status, _ := s.post("renew", s.signedReq("renew", key, m.ID, first, csr)); status != http.StatusConflict || s.signed != 1 {
		t.Fatalf("renewed too early: %d", status)
	}

	// Осталось меньше трети срока.
	cert, _ := parsePEMCert([]byte(m.CertPEM))
	third := cert.NotAfter.Sub(cert.NotBefore) / 3
	if winRenewDue(m, cert, cert.NotAfter.Add(-third-time.Minute)) || !winRenewDue(m, cert, cert.NotAfter.Add(-third+time.Minute)) {
		t.Fatal("renewal is not due in the last third of the validity")
	}

	// Администратор добавил имя: машина узнаёт об этом из ответа на отчёт.
	m.ExtraNames = "portal.company.local"
	if _, a := s.post("report", s.signedReq("report", key, m.ID, first, winReportOK)); a["renew"] != true {
		t.Fatalf("machine was not told about the new name: %v", a)
	}
	csr = winCSR(t, next, "srv01.company.local", "srv01", "portal.company.local")
	if status, _ := s.post("renew", s.signedReq("renew", next, m.ID, first, csr)); status != http.StatusUnauthorized {
		t.Fatalf("foreign key renewed the certificate: %d", status)
	}
	status, a := s.post("renew", s.signedReq("renew", key, m.ID, first, csr))
	if status != http.StatusOK || m.Serial != first || m.NextSerial != a["serial"] {
		t.Fatalf("renew: %d %v %+v", status, a, m)
	}
	if status, _ = s.post("renew", s.signedReq("renew", key, m.ID, first, csr)); status != http.StatusTooManyRequests || s.signed != 2 {
		t.Fatalf("the machine gets certificates one after another: %d, signed %d", status, s.signed)
	}

	// Ответ потерялся, позже машина повторила с новым ключом. Лишний сертификат отзывается.
	cert, _ = parsePEMCert([]byte(m.NextPEM))
	cert.NotBefore = cert.NotBefore.Add(-winPause)
	if err := s.reissue(m, cert, csr); err != nil {
		t.Fatal(err)
	}
	lost, retry := m.NextSerial, winKey(t)
	csr = winCSR(t, retry, "srv01.company.local", "srv01", "portal.company.local")
	if status, a = s.post("renew", s.signedReq("renew", key, m.ID, first, csr)); status != http.StatusOK {
		t.Fatalf("retry: %d %v", status, a)
	}
	if !slices.Equal(s.revoked, []string{lost}) {
		t.Fatalf("revoked %v, want the lost %s", s.revoked, lost)
	}

	// Машина установила новый сертификат, но отчёт не дошёл. Новый ключ всё равно подходит.
	m.ExtraNames = "portal.company.local api.company.local"
	installed := m.NextSerial
	last := winKey(t)
	csr = winCSR(t, last, "srv01.company.local", "srv01", "portal.company.local", "api.company.local")
	if status, a = s.post("renew", s.signedReq("renew", retry, m.ID, installed, csr)); status != http.StatusOK || m.Serial != installed {
		t.Fatalf("renew with the unconfirmed key: %d %v %+v", status, a, m)
	}
	if len(s.revoked) != 1 {
		t.Fatalf("installed certificate was revoked: %v", s.revoked)
	}
	if status, _ = s.post("report", s.signedReq("report", key, m.ID, first, winReportOK)); status != http.StatusUnauthorized {
		t.Fatalf("the replaced certificate still speaks for the machine: %d", status)
	}
}

func TestWindowsRenewalAfterExpiry(t *testing.T) {
	for _, tt := range []struct {
		expired time.Duration
		want    int
	}{{30 * 24 * time.Hour, http.StatusOK}, {winGrace + time.Hour, http.StatusForbidden}} {
		s := newWinStand(t)
		s.ttl = -tt.expired
		code, key := s.add("pc1.company.local"), winKey(t)
		_, a := s.enroll(code, "pc1.company.local", winCSR(t, key, "pc1.company.local", "pc1"))
		s.ttl = 0
		csr := winCSR(t, winKey(t), "pc1.company.local", "pc1")
		if status, b := s.post("renew", s.signedReq("renew", key, a["machine"].(string), a["serial"].(string), csr)); status != tt.want {
			t.Errorf("expired %s ago: %d %v", tt.expired, status, b)
		}
	}
}

func TestWindowsCertificateDoesNotOutliveCA(t *testing.T) {
	s := newWinStand(t)
	m, _ := s.install("srv01.company.local")
	cert, _ := parsePEMCert([]byte(m.CertPEM))
	if cert.NotAfter.After(s.ca.cert.NotAfter) {
		t.Fatalf("certificate until %s, CA until %s", cert.NotAfter, s.ca.cert.NotAfter)
	}
}

// reissue подменяет неподтверждённый сертификат таким же, но выпущенным раньше.
func (s *winStand) reissue(m *models.WinMachine, cert *x509.Certificate, csr string) error {
	der, err := x509.CreateCertificate(rand.Reader, cert, s.ca.cert, cert.PublicKey, s.ca.key)
	if err == nil {
		m.NextPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return err
}

func (s *winStand) asAdmin(handler http.HandlerFunc, id string) string {
	return s.as("admin", handler, id, "")
}

func (s *winStand) as(role string, handler http.HandlerFunc, id, form string) string {
	r := httptest.NewRequest(http.MethodPost, "/windows/"+id, strings.NewReader("csrf_token=tok&"+form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	r = r.WithContext(contextWithRoute(r, rctx))
	sess, _ := s.h.store.Get(r, "step-ui")
	sess.Values["csrf_token"], sess.Values["username"], sess.Values["role"] = "tok", "somebody", role
	w := httptest.NewRecorder()
	handler(w, r)
	r2 := httptest.NewRequest(http.MethodGet, "/windows", nil)
	for _, c := range w.Result().Cookies() {
		r2.AddCookie(c)
	}
	text := ""
	for _, m := range s.h.popFlash(httptest.NewRecorder(), r2) {
		text += m.Type + ": " + m.Text
	}
	return text
}

func TestWindowsBlockRevokesEveryLiveCertificate(t *testing.T) {
	s := newWinStand(t)
	m, key := s.install("srv01.company.local")
	first := m.Serial
	m.ExtraNames = "portal.company.local"
	next := winKey(t)
	csr := winCSR(t, next, "srv01.company.local", "srv01", "portal.company.local")
	if status, a := s.post("renew", s.signedReq("renew", key, m.ID, first, csr)); status != http.StatusOK {
		t.Fatalf("renew: %d %v", status, a)
	}
	second := m.NextSerial
	s.post("report", s.signedReq("report", next, m.ID, second, winReportOK))

	if text := s.asAdmin(s.h.WindowsDelete, m.ID); !strings.HasPrefix(text, "err: Сначала отключите") || s.db.machines[m.Name] == nil {
		t.Fatalf("a working machine was removed: %q", text)
	}
	s.caDown = true
	if text := s.asAdmin(s.h.WindowsBlock, m.ID); !strings.HasPrefix(text, "err: ") || m.Status != appdb.WinBlocked || m.Serial != second {
		t.Fatalf("CA is down: %q %+v", text, m)
	}
	if status, _ := s.post("report", s.signedReq("report", next, m.ID, second, winReportOK)); status != http.StatusForbidden {
		t.Fatalf("blocked machine is served: %d", status)
	}
	// Пока прежний сертификат не отозван, возвращать машину нельзя: ожил бы и её старый ключ.
	again := "machines=srv01.company.local&duration=8760h&code_ttl=24h"
	if text := s.as("admin", s.h.WindowsPost, "", again); !strings.Contains(text, "ещё не отозван") || m.Status != appdb.WinBlocked {
		t.Fatalf("machine with a live certificate is back: %q", text)
	}
	if err := appdb.AddWinMachine(s.h.db, &models.WinMachine{Name: m.Name}, true); !errors.Is(err, appdb.ErrWinBlocked) {
		t.Fatalf("database let it through: %v", err)
	}
	s.caDown = false
	if text := s.asAdmin(s.h.WindowsBlock, m.ID); !strings.HasPrefix(text, "ok: ") {
		t.Fatalf("block: %q", text)
	}
	if status, a := s.post("report", s.signedReq("report", next, m.ID, second, winReportOK)); status != http.StatusForbidden || a["error"] != winDisabled {
		t.Fatalf("the machine is not told that it is disabled: %d %v", status, a)
	}
	slices.Sort(s.revoked)
	if !slices.Equal(s.revoked, []string{first, second}) {
		t.Fatalf("revoked %v, want %s and %s", s.revoked, first, second)
	}
	for _, c := range s.db.certs {
		if c.Status != appdb.CertRevoked {
			t.Errorf("serial %s is %s in the common list", c.Serial, c.Status)
		}
	}
	if text := s.asAdmin(s.h.WindowsDelete, m.ID); !strings.HasPrefix(text, "ok: ") || len(s.db.machines) != 0 {
		t.Fatalf("delete: %q", text)
	}
}

func TestWindowsManagerCannotUndoBlock(t *testing.T) {
	s := newWinStand(t)
	m, _ := s.install("srv01.company.local")
	s.asAdmin(s.h.WindowsBlock, m.ID)
	form := "machines=SRV01.company.local&duration=8760h&code_ttl=24h"
	if text := s.as("manager", s.h.WindowsPost, "", form); !strings.HasPrefix(text, "err: ") || m.Status != appdb.WinBlocked {
		t.Fatalf("manager: %q, %s", text, m.Status)
	}
	if text := s.as("manager", s.h.WindowsDelete, m.ID, ""); !strings.HasPrefix(text, "err: ") || len(s.db.machines) != 1 {
		t.Fatalf("manager removed the machine: %q", text)
	}
	if text := s.as("manager", s.h.WindowsPost, "", "machines=srv02.company.local&duration=8760h&code_ttl=24h"); !strings.HasPrefix(text, "ok: ") {
		t.Fatalf("manager cannot add another machine: %q", text)
	}
	if text := s.as("admin", s.h.WindowsPost, "", form); !strings.HasPrefix(text, "ok: ") || m.Status != appdb.WinWaiting {
		t.Fatalf("admin: %q, %s", text, m.Status)
	}
}

func TestWindowsRevokedInCommonList(t *testing.T) {
	s := newWinStand(t)
	m, key := s.install("srv01.company.local")
	s.db.certs[0].Status = appdb.CertRevoked
	status, _ := s.post("report", s.signedReq("report", key, m.ID, m.Serial, winReportOK))
	if status != http.StatusForbidden || !strings.Contains(m.LastError, "отозван") {
		t.Fatalf("%d, page shows %q", status, m.LastError)
	}
	// Новый код возвращает машину в работу.
	code := s.add(m.Name)
	if status, a := s.enroll(code, m.Name, winCSR(t, winKey(t), m.Name, "srv01")); status != http.StatusOK {
		t.Fatalf("enroll again: %d %v", status, a)
	}
}

// Сертификат, который машина не подтвердила, отозвали в общем списке. Прежний ключ не должен
// получить вместо него ещё один.
func TestWindowsRevokedUnconfirmedCertificate(t *testing.T) {
	s := newWinStand(t)
	m, key := s.install("srv01.company.local")
	first := m.Serial
	m.ExtraNames = "portal.company.local"
	next := winKey(t)
	csr := winCSR(t, next, "srv01.company.local", "srv01", "portal.company.local")
	s.post("renew", s.signedReq("renew", key, m.ID, first, csr))
	revoke := func(serial string) {
		for _, c := range s.db.certs {
			if c.Serial == serial {
				c.Status = appdb.CertRevoked
			}
		}
	}
	// Отзыв прежнего, уже заменённого, машину с новым не останавливает.
	revoke(first)
	if status, a := s.post("report", s.signedReq("report", next, m.ID, m.NextSerial, winReportOK)); status != http.StatusOK {
		t.Fatalf("healthy machine is refused: %d %v", status, a)
	}

	m.ExtraNames = ""
	s.post("renew", s.signedReq("renew", next, m.ID, m.Serial, winCSR(t, winKey(t), "srv01.company.local", "srv01")))
	revoke(m.NextSerial)
	signed := s.signed
	if status, _ := s.post("renew", s.signedReq("renew", next, m.ID, m.Serial, csr)); status != http.StatusForbidden || s.signed != signed {
		t.Fatalf("the old key got another certificate: %d", status)
	}
}

func TestWindowsBlockDoesNotWaitForQueue(t *testing.T) {
	s := newWinStand(t)
	m, key := s.install("srv01.company.local")
	certFilesMu.Lock()
	done := make(chan string)
	go func() { done <- s.asAdmin(s.h.WindowsBlock, m.ID) }()
	status := func() string {
		s.db.mu.Lock()
		defer s.db.mu.Unlock()
		return m.Status
	}
	for i := 0; i < 200 && status() != appdb.WinBlocked; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	got := status()
	certFilesMu.Unlock()
	if text := <-done; got != appdb.WinBlocked || !strings.HasPrefix(text, "ok: ") {
		t.Fatalf("status in the queue: %s, answer %q", got, text)
	}
	_ = key
}

func TestWindowsAbandonedRequestIsDropped(t *testing.T) {
	s := newWinStand(t)
	m, key := s.install("srv01.company.local")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx)
	req := s.signedReq("report", key, m.ID, m.Serial, winReportOK)
	var known *winError
	if _, err := s.h.winReport(r, &req); !errors.As(err, &known) || known.status != http.StatusServiceUnavailable {
		t.Errorf("report: %v", err)
	}
	enroll := s.enrollReq(s.add("srv02.company.local"), "srv02.company.local", winCSR(t, key, "srv02.company.local", "srv02"))
	if _, err := s.h.winEnroll(r, &enroll); !errors.As(err, &known) || known.status != http.StatusServiceUnavailable || s.signed != 1 {
		t.Errorf("enroll: %v, signed %d", err, s.signed)
	}
}

// Запись в общем списке не сохранилась или попала туда через «Сканировать сервер» под именем папки.
func TestWindowsLostRecordComesBack(t *testing.T) {
	s := newWinStand(t)
	s.db.lostCert = true
	m, key := s.install("srv01.company.local")
	if len(s.db.certs) != 0 {
		t.Fatal("the record is saved")
	}
	s.db.lostCert = false
	s.post("report", s.signedReq("report", key, m.ID, m.Serial, winReportOK))
	if len(s.db.certs) != 1 || s.db.certs[0].Serial != m.Serial {
		t.Fatalf("record is not restored: %v", s.db.certs)
	}
	s.db.certs[0].Name = "windows_srv01.company.local"

	first := m.Serial
	m.ExtraNames = "portal.company.local"
	next := winKey(t)
	s.post("renew", s.signedReq("renew", key, m.ID, first, winCSR(t, next, "srv01.company.local", "srv01", "portal.company.local")))
	s.post("report", s.signedReq("report", next, m.ID, m.NextSerial, winReportOK))
	if len(s.db.certs) != 2 {
		t.Fatalf("the next certificate is not in the common list: %v", s.db.certs)
	}
	if text := s.asAdmin(s.h.WindowsBlock, m.ID); !strings.HasPrefix(text, "ok: ") || len(s.revoked) != 2 || !slices.Contains(s.revoked, first) {
		t.Fatalf("%q, revoked %v", text, s.revoked)
	}
}

// Запись прежнего сертификата не сохранилась, а машину сразу установили заново.
func TestWindowsLostRecordComesBackBeforeNewCertificate(t *testing.T) {
	s := newWinStand(t)
	s.db.lostCert = true
	m, _ := s.install("srv01.company.local")
	s.db.lostCert = false
	first := m.Serial
	s.install("srv01.company.local")
	if text := s.asAdmin(s.h.WindowsBlock, m.ID); !strings.HasPrefix(text, "ok: ") || len(s.revoked) != 2 || !slices.Contains(s.revoked, first) {
		t.Fatalf("%q, revoked %v, the first one is %s", text, s.revoked, first)
	}
}

// Добавить машину ещё раз советуют многие сообщения. Прежние имена и настройки от этого не пропадают.
func TestWindowsAddingAgainKeepsSettings(t *testing.T) {
	s := newWinStand(t)
	m, _ := s.install("srv01.company.local")
	m.ExtraNames = "portal.company.local"
	form := "machines=srv01.company.local%3B+www.company.local+portal.company.local%0Asrv02.company.local&duration=4380h&code_ttl=24h"
	text := s.as("manager", s.h.WindowsPost, "", form)
	if !strings.HasPrefix(text, "ok: ") || !strings.Contains(text, "раньше: 1,") {
		t.Fatalf("answer %q", text)
	}
	if m.ExtraNames != "portal.company.local www.company.local" || !m.RDP || m.IISSite != "Default Web Site" || m.CertHours != 8760 || m.Status != appdb.WinActive {
		t.Fatalf("settings are lost: %+v", m)
	}
	if n := s.db.machines["srv02.company.local"]; n.RDP || n.IISSite != "" || n.CertHours != 4380 {
		t.Fatalf("new machine: %+v", n)
	}

	codes := len(s.db.codes)
	var many []string
	for i := range winMaxExtra - 1 {
		many = append(many, "n"+strconv.Itoa(i))
	}
	if text := s.as("admin", s.h.WindowsPost, "", "machines=srv01.company.local%3B"+strings.Join(many, "+")+"&duration=8760h&code_ttl=24h"); !strings.HasPrefix(text, "err: ") || len(s.db.codes) != codes {
		t.Fatalf("more names than allowed: %q", text)
	}

	// «Изменить» присылает явную отметку.
	if text := s.as("admin", s.h.WindowsPost, "", form+"&replace=on"); !strings.HasPrefix(text, "ok: ") || strings.Contains(text, "раньше") {
		t.Fatalf("answer %q", text)
	}
	if m.ExtraNames != "www.company.local portal.company.local" || m.RDP || m.IISSite != "" || m.CertHours != 4380 {
		t.Fatalf("settings are not replaced: %+v", m)
	}
}

// Что видно на странице у машины, которую добавили ещё раз.
func TestWindowsPageState(t *testing.T) {
	s := newWinStand(t)
	m, _ := s.install("srv01.company.local")
	s.add("srv01.company.local\nsrv02.company.local")
	page := func() string {
		t.Helper()
		if err := os.Chdir(".."); err != nil {
			t.Fatal(err)
		}
		defer os.Chdir("handlers")
		r := httptest.NewRequest(http.MethodGet, "/windows", nil)
		sess, _ := s.h.store.Get(r, "step-ui")
		sess.Values["username"], sess.Values["role"] = "admin", "admin"
		w := httptest.NewRecorder()
		s.h.WindowsGet(w, r)
		return w.Body.String()
	}
	badges := func(html string) string {
		var out []string
		for _, b := range regexp.MustCompile(`<span class="badge (?:ok|warn|danger|blue|gray)">([^<:]+)</span>`).FindAllStringSubmatch(html, -1) {
			if b[1] != "RDP" {
				out = append(out, b[1])
			}
		}
		slices.Sort(out)
		return strings.Join(out, ",")
	}
	html := page()
	if got := badges(html); got != "ждёт скрипта,работает" || !strings.Contains(html, "Новый скрипт ещё не запускали") || !strings.Contains(html, "Уже работают: 1.") {
		t.Errorf("working machine: %s", got)
	}
	if !strings.Contains(html, `data-line="srv01.company.local" data-hours="8760h" data-rdp="true" data-site="Default Web Site"`) {
		t.Error("the button does not know the settings of the machine")
	}
	// Сертификат отозвали: сама машина уже ничего не получит, и повторное добавление это не скрывает.
	s.db.certs[0].Status, m.LastError = appdb.CertRevoked, "Сертификат этой машины отозван"
	s.add("srv01.company.local\nsrv02.company.local")
	if html := page(); badges(html) != "есть ошибка,ждёт скрипта" || strings.Contains(html, "Уже работают") {
		t.Errorf("revoked machine: %s", badges(html))
	}
	s.db.certs[0].Status, m.LastError = appdb.CertActive, ""
	past := time.Now().Add(-20 * 24 * time.Hour)
	m.LastSeen = &past
	if got := badges(page()); got != "ждёт скрипта,нет связи" {
		t.Errorf("silent machine: %s", got)
	}
	m.ExpiresAt = &past
	if html := page(); badges(html) != "ждёт скрипта,истёк" || strings.Contains(html, "Уже работают") {
		t.Errorf("expired machine: %s", badges(html))
	}
}

// Код, выданный новой машине с тем же именем, не гаснет от обычного продления на старой.
func TestWindowsRenewalKeepsFreshCode(t *testing.T) {
	s := newWinStand(t)
	m, key := s.install("srv01.company.local")
	code, next := s.add("srv01.company.local; portal.company.local"), winKey(t)
	names := []string{"srv01.company.local", "srv01", "portal.company.local"}
	s.post("renew", s.signedReq("renew", key, m.ID, m.Serial, winCSR(t, next, names...)))
	if status, _ := s.post("report", s.signedReq("report", next, m.ID, m.NextSerial, winReportOK)); status != http.StatusOK || m.CodeID != code.ID {
		t.Fatalf("report %d, the code is gone: %+v", status, m)
	}
	if status, a := s.enroll(code, m.Name, winCSR(t, winKey(t), names...)); status != http.StatusOK {
		t.Fatalf("new machine: %d %v", status, a)
	}
}

// Список отправили ещё раз, пока CA подписывал запрос по прежнему коду.
func TestWindowsNewCodeDuringSigning(t *testing.T) {
	s := newWinStand(t)
	code := s.add("srv01.company.local")
	var fresh *models.WinCode
	s.onSign = func() { s.onSign = nil; fresh = s.add("srv01.company.local") }
	csr := winCSR(t, winKey(t), "srv01.company.local", "srv01")
	if status, _ := s.enroll(code, "srv01.company.local", csr); status != http.StatusOK {
		t.Fatalf("first request: %d", status)
	}
	if status, a := s.enroll(fresh, "srv01.company.local", winCSR(t, winKey(t), "srv01.company.local", "srv01")); status != http.StatusOK {
		t.Fatalf("the new code is already used: %d %v", status, a)
	}
}

// Машина не смогла установить новый сертификат: в общем списке действует он, а работает прежний.
func TestWindowsExpiryIsAnnounced(t *testing.T) {
	s := newWinStand(t)
	messages := make(chan string, 9)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		messages <- string(raw)
	}))
	defer hook.Close()
	s.db.webhook = hook.URL
	m, _ := s.install("srv01.company.local")
	s.install("srv02.company.local")
	soon := time.Now().Add(10 * 24 * time.Hour)
	m.ExpiresAt, s.db.certs[0].Status = &soon, appdb.CertReplaced
	s.h.checkExpiringCertificates(context.Background())
	if len(messages) != 1 {
		t.Fatalf("%d notifications, want one", len(messages))
	}
	if text := <-messages; !strings.Contains(text, "srv01.company.local") {
		t.Fatal(text)
	}
	// Сертификат отозвали намеренно: предупреждать не о чем.
	s.db.certs[0].Status = appdb.CertRevoked
	s.h.checkExpiringCertificates(context.Background())
	if len(messages) != 0 {
		t.Fatal("a revoked certificate is announced")
	}
	// Пока машина и общий список говорят об одном сертификате, уведомление одно.
	s.db.certs[0].Status, s.db.certs[0].ExpiresAt = appdb.CertActive, &soon
	s.h.checkExpiringCertificates(context.Background())
	if len(messages) != 1 {
		t.Fatalf("%d notifications about one certificate", len(messages))
	}
}

func TestParseWinList(t *testing.T) {
	list, err := parseWinList(" SRV01.Company.Local ; Portal.company.local, 10.0.0.5;srv01 ::1\r\n\r\npc15\n")
	if err != nil || len(list) != 2 || list[0].Name != "srv01.company.local" || list[0].ExtraNames != "portal.company.local 10.0.0.5 ::1" || list[1].Name != "pc15" {
		t.Fatalf("%v %+v", err, list)
	}
	for _, bad := range []string{
		"", " \n ", "a.b\nA.B", "10.0.0.1", "*.company.local", "-srv.local", "srv 01.local", "srv/01", "srv01;*.local", "srv01;a@b.c",
		"srv01; tag:microsoft.com,2022-09-14:sid:S-1-5-21-1", "192.168.1", "srv01;192.168.001.020", "srv01;192.168.1", "srv01;192.168.1.300", "srv01;7", strings.Repeat("a", 60) + ".local", "сервер.local",
		strings.Repeat("x.local\n", 2), "s;" + strings.Repeat("1.2.3.4 ", 1) + strings.Join(func() (n []string) {
			for i := range 21 {
				n = append(n, "n"+strconv.Itoa(i))
			}
			return
		}(), " "),
	} {
		if list, err := parseWinList(bad); err == nil {
			t.Errorf("%q accepted: %+v", bad, list[0])
		}
	}
}

func TestPSString(t *testing.T) {
	for in, want := range map[string]string{"a": "'a'", "it's": "'it''s'", "’; calc": "'’’; calc'", "$(x)`": "'$(x)`'"} {
		if got := psString(in); got != want {
			t.Errorf("psString(%q) = %s, want %s", in, got, want)
		}
	}
}

// runPowerShell выполняет скачанный скрипт настоящим Windows PowerShell. Хранилища, службы и
// планировщик заданий подменены: на компьютере разработчика тест ничего не меняет.
// secret кладётся рядом со скриптом, как в распакованном архиве.
func (s *winStand) runPowerShell(script []byte, secret, stubs, call string) (string, error) {
	s.t.Helper()
	text := strings.TrimSuffix(strings.TrimSpace(string(script)), "Install-StepClient $Secret")
	if text == strings.TrimSpace(string(script)) {
		s.t.Fatal("the script does not end with Install-StepClient")
	}
	dir := s.t.TempDir()
	if secret != "" {
		if err := os.WriteFile(filepath.Join(dir, winCodeFile), []byte(secret+"\r\n"), 0o600); err != nil {
			s.t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "test.ps1")
	text += "\r\n$StepDir = " + psString(filepath.Join(dir, "client")) + "\r\n" + stubs + "\r\n" + call + "\r\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
		"[Console]::OutputEncoding=[Text.Encoding]::UTF8; try { & "+psString(path)+" } catch { 'FAILED: ' + $_.Exception.Message; exit 1 }").CombinedOutput()
	return string(out), err
}

func (s *winStand) script(code *models.WinCode) ([]byte, error) {
	if err := os.Chdir(".."); err != nil { // шаблоны лежат рядом с handlers
		return nil, err
	}
	defer os.Chdir("handlers")
	return s.h.winScript(code, s.srv.URL)
}

const winStubs = `
$script:certs = @{}
function Assert-StepMachine {}
function Get-StepMachineName { 'srv01.company.local' }
function Wait-StepTask { "waited, config: $(Test-Path "$StepDir\client.ps1")" }
function New-StepFolder { [void](New-Item -ItemType Directory -Force $StepDir); "folder ready, scripts: $(@(Get-ChildItem $StepDir -Filter *.ps1).Count)" }
function Register-StepTask { 'task registered' }
function Add-StepCA($Certificate, $StoreName) { "$StoreName store: $($Certificate.Subject)" | Out-Host }
function Set-StepServices($Settings, $New, $Old) { "services: rdp=$($Settings.rdp) iis=$($Settings.iisSite) names=$($Settings.names -join ',') old=$(@($Old).Count)" | Out-Host; return $script:trouble }
function Get-StepCertificate($Thumbprint) { return $script:certs[$Thumbprint] }
function Remove-StepExpired($Current) {}
function Remove-StepRequest($Request) { 'request removed' | Out-Host }
function New-StepRequest([string[]]$Names) {
    $rsa = New-Object Security.Cryptography.RSACng 2048
    $req = New-Object Security.Cryptography.X509Certificates.CertificateRequest("CN=$($Names[0])", $rsa, 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $san = New-Object Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder
    foreach ($n in $Names) { $ip = $null; if ([Net.IPAddress]::TryParse($n, [ref]$ip)) { $san.AddIpAddress($ip) } else { $san.AddDnsName($n) } }
    $req.CertificateExtensions.Add($san.Build())
    $enrollment = New-Object psobject
    $enrollment | Add-Member ScriptMethod InstallResponse {
        param($flags, $cert, $kind, $password)
        $leaf = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($cert))
        $script:certs[$leaf.Thumbprint] = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($leaf, $script:lastKey)
    }
    $script:lastKey = $rsa
    return @{ Key = $rsa; Enrollment = $enrollment; Csr = [Convert]::ToBase64String($req.CreateSigningRequest()) }
}
`

func TestWindowsClientScript(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs Windows PowerShell")
	}
	s := newWinStand(t)
	code := s.add("srv01.company.local; portal.company.local 192.168.1.20")
	script, err := s.script(code)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(script, []byte("\xef\xbb\xbf")) || bytes.Contains(script, []byte("{{")) || bytes.Count(script, []byte("\n")) != bytes.Count(script, []byte("\r\n")) {
		t.Fatal("wrong encoding, line endings or leftovers of the template")
	}

	if bytes.Contains(script, []byte(code.Secret)) {
		t.Fatal("the secret is in the text of the script: Windows writes it to the event log")
	}
	if out, err := s.runPowerShell(script, "", winStubs, "Install-StepClient $Secret"); err == nil || !strings.Contains(out, "Нет кода доступа") {
		t.Fatalf("no code file: %v %s", err, out)
	}

	// Часы отстают: код не должен потратиться, после сверки времени тот же скрипт сработает.
	out, err := s.runPowerShell(script, code.Secret, winStubs, `
$api = ${function:Invoke-StepApi}
function Invoke-StepApi($Config, [string]$Action, $Body) { $a = & $api $Config $Action $Body; if ($a.now) { $a.now += 100 }; return $a }
Install-StepClient $Secret`)
	if err == nil || !strings.Contains(out, "Часы этой машины") || s.signed != 0 {
		t.Fatalf("late clock: %v, signed %d\n%s", err, s.signed, out)
	}

	// Установка поверх испорченных настроек, затем две ежедневные проверки.
	out, err = s.runPowerShell(script, code.Secret, winStubs, `
[void](New-Item -ItemType Directory -Force $StepDir); [IO.File]::WriteAllBytes("$StepDir\config.json", (New-Object byte[] 300))
Install-StepClient $Secret
$script:trouble = 'IIS: нет сайта'
Update-StepCertificate
Update-StepCertificate
Get-Content -LiteralPath (Join-Path $StepDir 'config.json') -Raw -Encoding UTF8
Get-Content -LiteralPath (Join-Path $StepDir 'log.txt') -Raw -Encoding UTF8
$saved = Get-Content -LiteralPath (Join-Path $StepDir 'client.ps1') -Raw -Encoding UTF8
if ($saved -match $([regex]::Escape('`+code.Secret+`')) -or $saved -match '`+code.ID+`') { 'CODE IS SAVED ON DISK' }
$e = $null; [void][Management.Automation.Language.Parser]::ParseInput($saved, [ref]$null, [ref]$e); "client.ps1 errors: $($e.Count)"
"files: $((Get-ChildItem $StepDir | Sort-Object Name).Name -join ',')"
`)
	t.Log(out)
	if err != nil {
		t.Fatal(err)
	}
	m := s.db.machines["srv01.company.local"]
	if m.Status != appdb.WinActive || m.LastError != "IIS: нет сайта" || !strings.Contains(m.OS, "Windows") {
		t.Errorf("machine: %+v", m)
	}
	for _, want := range []string{"waited, config: False", "folder ready, scripts: 0", "task registered", "Root store: CN=root", "client.ps1 errors: 0", "files: client.ps1,config.json,log.txt", `"machine":`, "names=srv01.company.local,srv01,portal.company.local,192.168.1.20"} {
		if !strings.Contains(out, want) {
			t.Errorf("output has no %q", want)
		}
	}
	if strings.Contains(out, "CODE IS SAVED ON DISK") {
		t.Error("the enrollment code stays on the machine")
	}
}

func TestWindowsClientRenewsAndChecksServer(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs Windows PowerShell")
	}
	s := newWinStand(t)
	code := s.add("srv01.company.local")
	script, err := s.script(code)
	if err != nil {
		t.Fatal(err)
	}
	// Сертификат выпущен давно, и осталось меньше трети срока: его пора продлевать сразу.
	s.age, s.ttl = winPause, winPause/3
	out, err := s.runPowerShell(script, code.Secret, winStubs, `
Install-StepClient $Secret
$many = Get-Content -LiteralPath (Join-Path $StepDir 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$many.old = @(1..8 | ForEach-Object { "T$_" }); Save-StepConfig $many   # на сайте мог остаться самый первый
$install = ${function:Install-StepCertificate}
function Install-StepCertificate($Config, $Request, $Answer) { throw 'хранилище не ответило' }
Update-StepCertificate
"failed: $((Get-Content -LiteralPath (Join-Path $StepDir 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json).problem)"
${function:Install-StepCertificate} = $install
$before = (Get-Content -LiteralPath (Join-Path $StepDir 'config.json') -Raw | ConvertFrom-Json)
Update-StepCertificate
Update-StepCertificate
$after = (Get-Content -LiteralPath (Join-Path $StepDir 'config.json') -Raw | ConvertFrom-Json)
"serials $($before.serial) -> $($after.serial), old: $($after.old.Count), first kept: $($after.old -contains $before.thumbprint -and $after.old -contains 'T1')"
`)
	t.Log(out)
	if err != nil {
		t.Fatal(err)
	}
	// 1002 машина не установила: сервер узнал об этом, а при следующем продлении отозвал его.
	for _, want := range []string{"failed: Сертификат не продлён: хранилище не ответило", "serials 1001 -> 1004, old: 10, first kept: True"} {
		if !strings.Contains(out, want) {
			t.Errorf("output has no %q", want)
		}
	}
	if n := strings.Count(out, "services: "); n != 4 {
		t.Errorf("services were set %d times, want 4: also when the renewal fails", n)
	}
	if m := s.db.machines["srv01.company.local"]; m.Serial != "1004" || m.LastError != "" || !slices.Equal(s.revoked, []string{"1002"}) {
		t.Errorf("machine %+v, revoked %v", m, s.revoked)
	}
	if !slices.Contains(s.db.reports, "Сертификат не продлён: хранилище не ответило") {
		t.Errorf("the page did not learn about the failure: %q", s.db.reports)
	}

	// Чужой сертификат HTTPS: код и запрос к нему уйти не должны.
	other := newTestCA(t, "someone else")
	s.h.cfg.SSLCert = filepath.Join(t.TempDir(), "other.crt")
	os.WriteFile(s.h.cfg.SSLCert, []byte(other.pem()), 0o600)
	code = s.add("srv01.company.local")
	if script, err = s.script(code); err != nil {
		t.Fatal(err)
	}
	if out, err = s.runPowerShell(script, code.Secret, winStubs, "Install-StepClient $Secret"); err == nil || !strings.Contains(out, "Нет связи") {
		t.Errorf("the script talks to a server with another certificate: %v\n%s", err, out)
	}
}

func TestWindowsArchive(t *testing.T) {
	s := newWinStand(t)
	code := s.add("srv01.company.local")
	if err := os.Chdir(".."); err != nil {
		t.Fatal(err)
	}
	raw, err := s.h.winArchive(code, "https://ca.company.local")
	os.Chdir("handlers")
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range z.File {
		r, _ := f.Open()
		data, _ := io.ReadAll(r)
		files[f.Name] = string(data)
	}
	script := files[winScriptFile]
	if len(files) != 2 || files[winCodeFile] != code.Secret+"\r\n" || strings.Contains(script, code.Secret) || !strings.Contains(script, "url = 'https://ca.company.local'") {
		t.Fatalf("archive: %d files, code file %q", len(files), files[winCodeFile])
	}
}

// Службы: IIS и удалённый рабочий стол подменены, проверяется только выбор клиента.
func TestWindowsClientDoesNotBreakServices(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs Windows PowerShell")
	}
	s := newWinStand(t)
	code := s.add("srv01.company.local")
	script, err := s.script(code)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.runPowerShell(script, code.Secret, `
function New-TestCert([string]$Issuer, [string[]]$Names, [int]$Days = 100) {
    $rsa = New-Object Security.Cryptography.RSACng 2048
    $dn = New-Object Security.Cryptography.X509Certificates.X500DistinguishedName "CN=$($Names[0])"
    $req = New-Object Security.Cryptography.X509Certificates.CertificateRequest($dn, $rsa, 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $san = New-Object Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder
    foreach ($n in $Names) { if ($n -match '^[\d.]+$') { $san.AddIpAddress($n) } else { $san.AddDnsName($n) } }
    $req.CertificateExtensions.Add($san.Build())
    $by = if ($Issuer) { "CN=$Issuer" } else { "CN=$($Names[0])" }
    $gen = [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($rsa, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $end = [DateTimeOffset]::Now.AddDays($Days)
    return $req.Create((New-Object Security.Cryptography.X509Certificates.X500DistinguishedName $by), $gen, $end.AddDays(-200), $end, [byte[]](1, 2, 3))
}
$new = New-TestCert 'Our CA' @('srv01.company.local', 'srv01', '192.168.1.20')
$store = @{
    self = New-TestCert '' @('srv01'); expired = New-TestCert 'Public CA' @('www.company.ru') -1; bought = New-TestCert 'Public CA' @('www.company.ru')
    portal = New-TestCert 'Our CA' @('portal.company.local', 'srv01.company.local'); subset = New-TestCert 'Our CA' @('SRV01.company.local', '192.168.1.20')
    otherip = New-TestCert 'Our CA' @('srv01.company.local', '10.0.0.9'); star = New-TestCert 'Our CA' @('*.company.local')
    prev = New-TestCert 'Our CA' @('srv01.company.local', 'portal.company.local'); idn = New-TestCert 'Our CA' @('srv01.company.local', 'xn--80aswg.company.local'); prevold = New-TestCert 'Our CA' @('srv01.company.local', 'portal.company.local') -1
}
$prev = $store.prev.Thumbprint
function Get-StepCertificate($Thumbprint) { $store.Values | Where-Object { $_.Thumbprint -eq $Thumbprint } }
function Get-Service { if (-not $script:noIis) { 'W3SVC' } }
function Get-Module { 'WebAdministration' }
function Import-Module {}
function Get-Website { [pscustomobject]@{ Name = 'Default Web Site' }; [pscustomobject]@{ Name = 'Portal' } }
function Get-ChildItem($Path, [switch]$Recurse) {
    if ($Path -like 'IIS:*') { return $script:ports }
    return $store.Values
}
function Get-NetTCPConnection { $script:listeners }
function Get-Process { [pscustomobject]@{ ProcessName = 'nginx' } }
function Add-Binding($Site, $Info, $Hash, $Flags = 0) {
    # Как в Windows: с SNI сертификат у каждого имени свой, без него один на адрес и порт.
    $b = [pscustomobject]@{ Site = $Site; bindingInformation = $Info; sslFlags = $Flags; Key = $(if ($Flags -band 1) { $Info } else { $Info -replace ':[^:]*$', '' }) }
    if ($Hash) { $script:ssl[$b.Key] = $Hash }
    $b | Add-Member ScriptProperty certificateHash { $script:ssl[$this.Key] }
    $b | Add-Member ScriptMethod AddSslCertificate { param($t, $s) $script:ssl[$this.Key] = $t; $script:calls += "$($this.Site) $($this.bindingInformation)" }
    $script:bindings += $b
}
function Get-WebBinding($Name, $Protocol) { $script:bindings | Where-Object { -not $Name -or $_.Site -eq $Name } }
function New-WebBinding($Name, $Protocol, $Port, $IPAddress) { Add-Binding $Name "${IPAddress}:${Port}:" ''; $script:calls += "new $Name" }
function Test-Iis($Title, [scriptblock]$Prepare, [string[]]$Old, $Site = 'Default Web Site', [string[]]$More = @()) {
    $script:ssl = @{}; $script:bindings = @(); $script:calls = @(); $script:ports = @(); $script:listeners = @([pscustomobject]@{ OwningProcess = 4 })
    . $Prepare
    $problem = Set-StepServices ([pscustomobject]@{ rdp = $false; iisSite = $Site; names = @('srv01.company.local', 'srv01', '192.168.1.20') + $More }) $new $Old
    "$Title => [$($calls -join '; ')] $problem"
}
`, `
Test-Iis 'empty' { }
Test-Iis 'taken' { Add-Binding 'Portal' '*:443:' $store.self.Thumbprint }
Test-Iis 'program' { $script:listeners += [pscustomobject]@{ OwningProcess = 777 } }
Test-Iis 'self' { Add-Binding 'Default Web Site' '*:443:' $store.self.Thumbprint }
Test-Iis 'expired' { Add-Binding 'Default Web Site' '*:443:' $store.expired.Thumbprint }
Test-Iis 'bought' { Add-Binding 'Default Web Site' '*:443:' $store.bought.Thumbprint }
Test-Iis 'portal' { Add-Binding 'Default Web Site' '*:443:' $store.portal.Thumbprint }
Test-Iis 'otherip' { Add-Binding 'Default Web Site' '*:443:' $store.otherip.Thumbprint }
Test-Iis 'subset' { Add-Binding 'Default Web Site' '*:443:' $store.subset.Thumbprint }
Test-Iis 'foreign name' { Add-Binding 'Default Web Site' '*:443:portal.company.local' $store.expired.Thumbprint 1 }
Test-Iis 'two names' { Add-Binding 'Default Web Site' '*:443:portal.company.local' $store.bought.Thumbprint 1; Add-Binding 'Default Web Site' '*:443:srv01.company.local' '' 1 }
Test-Iis 'renewal' { Add-Binding 'Default Web Site' '*:443:' 'OLD'; Add-Binding 'Portal' '*:8443:' 'OLD' } @('OLD')
Test-Iis 'done' { Add-Binding 'Default Web Site' '*:443:' $new.Thumbprint }
Test-Iis 'star' { Add-Binding 'Default Web Site' '*:443:' $store.star.Thumbprint }
Test-Iis 'star name' { Add-Binding 'Default Web Site' '*:443:*.company.local' '' 1 }
$sites = { Add-Binding 'Default Web Site' '*:443:srv01.company.local' $prev 1; Add-Binding 'Default Web Site' '*:443:portal.company.local' $prev 1; Add-Binding 'Portal' '*:8443:' $prev }
Test-Iis 'fewer names' $sites @($prev)
Test-Iis 'iis off' $sites @($prev) ''
Test-Iis 'iis off, expired' { Add-Binding 'Portal' '*:443:portal.company.local' $store.prevold.Thumbprint 1 } @($store.prevold.Thumbprint) ''
Test-Iis 'iis off, foreign' { Add-Binding 'Portal' '*:443:' $store.bought.Thumbprint } @($prev) ''
$a = { Add-Binding 'Portal' '*:443:portal.company.local' $prev }; $b = { Add-Binding 'Default Web Site' '*:443:srv01.company.local' $prev }
Test-Iis 'shared, lost first' { . $a; . $b } @($prev)
Test-Iis 'shared, lost last' { . $b; . $a } @($prev)
Test-Iis 'shared, no name' { Add-Binding 'Default Web Site' '*:443:' $prev; . $a; Add-Binding 'Portal' '*:8443:' $prev } @($prev) ''
$idn = $store.idn.Thumbprint
Test-Iis 'idn listed' { Add-Binding 'Portal' '*:443:сайт.company.local' $idn 1 } @($idn) '' @('xn--80aswg.company.local')
Test-Iis 'idn lost' { Add-Binding 'Portal' '*:443:xn--80aswg.company.local' $idn 1 } @($idn) ''
Test-Iis 'idn lost too' { Add-Binding 'Portal' '*:443:сайт.company.local' $idn 1 } @($idn) ''
Test-Iis 'idn site' { Add-Binding 'Default Web Site' '*:443:сайт.company.local' '' 1 } @() 'Default Web Site' @('xn--80aswg.company.local')
$noIis = $true
Test-Iis 'no iis' $sites @($prev) ''
$noIis = $false

function Grant-StepKeyRead {}
function Start-Sleep {}
function Remove-ItemProperty { $script:rdp.SSLCertificateSHA1Hash = $null }
function Get-StepRdpSetting { return $script:rdp }
function Set-CimInstance($InputObject, $Property) { if ($script:refuse) { throw 'Invalid parameter ' }; $script:rdp.SSLCertificateSHA1Hash = $Property.SSLCertificateSHA1Hash }
function Get-StepRdpShown { $a = $script:answers[0]; $script:answers = @($script:answers | Select-Object -Skip 1); if ($a -eq 'fail') { throw 'сбой TLS' }; return $a }
function Test-Rdp($Title, $Type, $Hash, $Answers, $Want = $true) {
    $script:rdp = [pscustomobject]@{ SSLCertificateSHA1Hash = $Hash; SSLCertificateSHA1HashType = $Type }
    $script:answers = $Answers
    $problem = Set-StepServices ([pscustomobject]@{ rdp = $Want; iisSite = '' }) $new @('OLD')
    "rdp $Title => $(if ($rdp.SSLCertificateSHA1Hash -eq $new.Thumbprint) { 'new' } else { $rdp.SSLCertificateSHA1Hash }) $problem"
}
$n = $new.Thumbprint
Test-Rdp 'default' 1 'AUTO' @('AUTO', $n, $n)
Test-Rdp 'policy' 2 'GPO' @('GPO')
Test-Rdp 'silent' 3 'OLD' @('OLD', '', '', '')
Test-Rdp 'slow' 3 'OLD' @('OLD', '', $n, $n)
Test-Rdp 'broken' 3 'OLD' @('OLD', 'fail')
Test-Rdp 'off' 1 'AUTO' @('', '')
$refuse = $true
Test-Rdp 'refused' 3 'OLD' @('OLD')
$refuse = $false
Test-Rdp 'unticked' 3 'OLD' @('OLD', $n, $n) $false
Test-Rdp 'never ticked' 3 'SOMEONE' @('SOMEONE') $false
Test-Rdp 'bought' 3 $store.bought.Thumbprint @('X')
`)
	t.Log(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"empty => [new Default Web Site; Default Web Site *:443:] \r\n",
		"taken => [] IIS: порт 443 занят другим сайтом",
		"program => [] IIS: порт 443 занят другой программой (nginx)",
		"self => [Default Web Site *:443:] \r\n",
		"expired => [Default Web Site *:443:] \r\n",
		"bought => [] IIS: уже стоит действующий сертификат другого центра",
		"portal => [] IIS: уже стоит сертификат вашего CA с другими именами (portal.company.local)",
		"otherip => [] IIS: уже стоит сертификат вашего CA с другими именами (10.0.0.9)",
		"subset => [Default Web Site *:443:] \r\n",
		"foreign name => [] IIS: у сайта «Default Web Site» другие имена (portal.company.local)",
		"two names => [Default Web Site *:443:srv01.company.local] \r\n",
		"renewal => [Default Web Site *:443:; Portal *:8443:] \r\n",
		"done => [] \r\n",
		"star => [] IIS: уже стоит сертификат вашего CA с другими именами (*.company.local), он не заменён. Имя со звёздочкой в список не добавить",
		"star name => [] IIS: у сайта «Default Web Site» другие имена (*.company.local). Имя со звёздочкой в список не добавить",
		"fewer names => [Default Web Site *:443:srv01.company.local; Portal *:8443:] IIS: в новом сертификате нет имён portal.company.local, на этих сайтах остался прежний",
		"iis off => [Default Web Site *:443:srv01.company.local; Portal *:8443:] IIS: в новом сертификате нет имён portal.company.local",
		"iis off, expired => [Portal *:443:portal.company.local] \r\n",
		"iis off, foreign => [] \r\n",
		"shared, lost first => [] IIS: в новом сертификате нет имён portal.company.local, на этих сайтах и на соседних с тем же портом остался прежний. Добавьте эти имена машине в списке\r\n",
		"shared, lost last => [] IIS: в новом сертификате нет имён portal.company.local, на этих сайтах и на соседних с тем же портом остался прежний. Добавьте эти имена машине в списке\r\n",
		"shared, no name => [Portal *:8443:] IIS: в новом сертификате нет имён portal.company.local, на этих сайтах и на соседних",
		"idn listed => [Portal *:443:сайт.company.local] \r\n",
		"idn lost => [] IIS: в новом сертификате нет имён xn--80aswg.company.local, на этих сайтах остался прежний",
		"idn lost too => [] IIS: в новом сертификате нет имён xn--80aswg.company.local, на этих сайтах остался прежний",
		"idn site => [Default Web Site *:443:сайт.company.local] \r\n",
		"no iis => [] \r\n",
		"rdp unticked => new \r\n",
		"rdp never ticked => SOMEONE \r\n",
		"rdp default => new \r\n",
		"rdp policy => GPO Удалённый рабочий стол: сертификат задан групповой политикой",
		"rdp silent => OLD Удалённый рабочий стол: с новым сертификатом служба не ответила, возвращён прежний (сертификат не показан)",
		"rdp slow => new \r\n",
		"rdp broken => OLD Удалённый рабочий стол: с новым сертификатом служба не ответила, возвращён прежний (сбой TLS)",
		"rdp off => new \r\n",
		"rdp refused => OLD Удалённый рабочий стол: служба не приняла сертификат (Invalid parameter)\r\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output has no %q", want)
		}
	}
	if !strings.Contains(out[strings.Index(out, "rdp bought"):], "другого центра") {
		t.Error("a purchased certificate of RDP was replaced")
	}
}

// Обе готовые команды со страницы: секрет доходит до скрипта, отметка «скачан из интернета» не
// мешает. Удалённую машину заменяет Start-Job: параметры он передаёт так же.
func TestWindowsReadyCommands(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs Windows PowerShell")
	}
	s := newWinStand(t)
	code := s.add("srv01.company.local")
	script, err := s.script(code)
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile("../templates/windows.html")
	if err != nil {
		t.Fatal(err)
	}
	commands := regexp.MustCompile(`<code>(powershell\.exe [^\n]*?)</code>`).FindAllStringSubmatch(string(page), -1)
	if len(commands) != 2 {
		t.Fatalf("%d commands on the page", len(commands))
	}
	remote := regexp.MustCompile(`Invoke-Command -ComputerName .* -FilePath (\S+)`).ReplaceAllString(commands[0][1], "Start-Job -FilePath (Resolve-Path $1)")
	remote = strings.TrimSuffix(remote, `"`) + ` | Receive-Job -Wait"`

	head, _, ok := bytes.Cut(script, []byte("$StepClient = @'"))
	if !ok {
		t.Fatal("no client in the script")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, winScriptFile)
	if err := os.WriteFile(filepath.Join(dir, winCodeFile), []byte(code.Secret+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{remote, commands[1][1]} {
		if err := os.WriteFile(path, append(slices.Clone(head), `"secret: $Secret, $($Secret.GetType().Name)"`...), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		cmd := exec.CommandContext(ctx, "cmd.exe")
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader("@echo off\r\n" + command + "\r\nexit\r\n")
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil || !strings.Contains(string(out), "secret: "+code.Secret+", String") {
			t.Errorf("%s\n%v %s", command, err, out)
		}
		if _, err := os.Stat(path + ":Zone.Identifier"); err == nil {
			t.Errorf("the script is still marked as downloaded: %s", command)
		}
	}
}

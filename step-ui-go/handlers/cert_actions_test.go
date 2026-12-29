package handlers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	revokedInDB = "UPDATE certificates SET status=$1 WHERE id=$2 |revoked"
	revokedOK   = "ok: Сертификат отозван. Клиенты, которые проверяют CRL, узнают об этом в течение суток"
)

// useStep подменяет step CLI и собирает вызовы.
func useStep(answer func(args string) (string, error)) *[]string {
	calls := &[]string{}
	runStep = func(_ time.Duration, args ...string) (string, error) {
		line := strings.Join(args, " ")
		*calls = append(*calls, line)
		return answer(line)
	}
	return calls
}

func revokeAnswer(revokeErr error) func(string) (string, error) {
	return func(args string) (string, error) {
		if strings.HasPrefix(args, "ca token --revoke") {
			return "TOKEN\n", nil
		}
		return "", revokeErr
	}
}

func TestRevoke(t *testing.T) {
	tests := []struct {
		name     string
		tokenErr error
		err      error
		revoked  bool
		flash    string
	}{
		{"CA accepted", nil, nil, true, revokedOK},
		{"CA is down", nil, errors.New("connection refused"), false, "err: Сертификат не отозван: connection refused"},
		{"wrong provisioner password", errors.New("failed to decrypt"), nil, false, "err: Сертификат не отозван: failed to decrypt"},
		{"already revoked in CA", nil, errors.New("certificate with serial number '42' is Already Revoked."), true, revokedOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newStand(t)
			calls := useStep(func(args string) (string, error) {
				if tt.tokenErr != nil {
					return "", tt.tokenErr
				}
				return revokeAnswer(tt.err)(args)
			})
			w := s.do(http.MethodPost, "/revoke/1", url.Values{})
			if got := s.db.saw(revokedInDB); got != tt.revoked {
				t.Errorf("status changed to revoked = %v, want %v", got, tt.revoked)
			}
			if got := s.db.saw("INSERT INTO cert_history"); got != tt.revoked {
				t.Errorf("history written = %v, want %v", got, tt.revoked)
			}
			if got := s.flash(w); got != tt.flash {
				t.Errorf("user sees %q, want %q", got, tt.flash)
			}
			for _, c := range *calls {
				if !strings.HasSuffix(c, " 42") {
					t.Errorf("step called without the serial from the database: %s", c)
				}
			}
		})
	}
}

func TestRevokeRefusals(t *testing.T) {
	t.Run("certificate of another CA", func(t *testing.T) {
		s := newStand(t)
		if err := os.WriteFile(s.crt, []byte(newTestCA(t, "other").issue(t, 42, time.Hour).crt), 0o600); err != nil {
			t.Fatal(err)
		}
		calls := useStep(revokeAnswer(nil))
		w := s.do(http.MethodPost, "/revoke/1", url.Values{})
		if len(*calls) > 0 || s.db.saw(revokedInDB) || !strings.Contains(s.flash(w), "другой центр") {
			t.Fatalf("foreign certificate: step calls %v, flash %q", *calls, s.flash(w))
		}
	})
	t.Run("no serial in the database", func(t *testing.T) {
		s := newStand(t)
		s.db.cert.Serial = ""
		calls := useStep(revokeAnswer(nil))
		s.do(http.MethodPost, "/revoke/1", url.Values{})
		if len(*calls) > 0 || s.db.saw(revokedInDB) {
			t.Fatal("certificate without a serial was reported as revoked")
		}
	})
}

// После перевыпуска по тому же пути лежит новый сертификат, отзывать надо старый.
func TestRevokeReplacedCertificateUsesItsOwnSerial(t *testing.T) {
	s := newStand(t)
	s.db.cert.Serial, s.db.cert.Status = "7", "replaced"
	calls := useStep(revokeAnswer(nil))
	s.do(http.MethodPost, "/revoke/1", url.Values{})
	if len(*calls) != 2 || !strings.HasSuffix((*calls)[1], " 7") {
		t.Fatalf("wrong certificate would be revoked: %v", *calls)
	}
}

func TestRevokeWarnsWithoutCRL(t *testing.T) {
	s := newStand(t)
	if err := os.WriteFile(s.caConfig, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	useStep(revokeAnswer(nil))
	if got := s.flash(s.do(http.MethodPost, "/revoke/1", url.Values{})); !strings.Contains(got, "CRL") {
		t.Fatalf("user is not told that clients still trust the certificate: %q", got)
	}
}

func TestRevokeWarnsWhenCertificateHasNoCRLAddress(t *testing.T) {
	s := newStand(t)
	s.ca.crlURLs = nil
	if err := os.WriteFile(s.crt, []byte(s.ca.issue(t, 42, time.Hour).crt), 0o600); err != nil {
		t.Fatal(err)
	}
	useStep(revokeAnswer(nil))
	if got := s.flash(s.do(http.MethodPost, "/revoke/1", url.Values{})); !strings.Contains(got, "адреса списка в нём нет") {
		t.Fatalf("user is not told that the certificate has no CRL address: %q", got)
	}
}

func TestCheckCRL(t *testing.T) {
	s := newStand(t)
	other := newTestCA(t, "other")
	crl := func(ca *testCA, next time.Duration) []byte {
		raw, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: time.Now().Add(-48 * time.Hour), NextUpdate: time.Now().Add(next),
			RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(42), RevocationTime: time.Now()}},
		}, ca.cert, ca.key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/1.0/crl" || body == nil {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	s.h.cfg.CAURL = "https://127.0.0.1:9443"
	enabled := `{"insecureAddress": ":` + port + `", "crl": {"enabled": true, "idpURL": "http://ca.local/1.0/crl"}}`

	for _, tt := range []struct {
		name, config string
		body         []byte
		status, text string
	}{
		{"published", enabled, crl(s.ca, time.Hour), "ok", "1 revoked"},
		{"signed by another CA", enabled, crl(other, time.Hour), "err", "signature"},
		{"outdated", enabled, crl(s.ca, -time.Hour), "err", "outdated"},
		{"not served", enabled, nil, "err", "404"},
		{"no listener", `{"insecureAddress": "", "crl": {"enabled": true}}`, nil, "err", "insecureAddress"},
		{"disabled", `{}`, nil, "warn", "disabled"},
	} {
		if err := os.WriteFile(s.caConfig, []byte(tt.config), 0o600); err != nil {
			t.Fatal(err)
		}
		body = tt.body
		var checks []HealthCheck
		s.h.checkCRL(context.Background(), &checks)
		if len(checks) != 1 || checks[0].Status != tt.status || !strings.Contains(checks[0].Detail, tt.text) {
			t.Errorf("%s: %+v, want %s with %q", tt.name, checks, tt.status, tt.text)
		}
	}
}

func TestRenewKeepsCertificateParameters(t *testing.T) {
	s := newStand(t)
	renewed := s.ca.issue(t, 43, 48*time.Hour)
	calls := useStep(func(string) (string, error) {
		return "", errors.Join(os.WriteFile(s.crt, []byte(renewed.crt), 0o600), os.WriteFile(s.key, []byte(renewed.key), 0o600))
	})
	w := s.do(http.MethodPost, "/renew/1", url.Values{})
	if got := s.flash(w); got != "ok: Сертификат перевыпущен" {
		t.Fatalf("user sees %q", got)
	}
	if len(*calls) != 1 {
		t.Fatalf("step calls: %v", *calls)
	}
	for _, want := range []string{"--san site.local", "--san www.site.local", "--san 10.0.0.7", "--kty EC --curve P-384", "--not-after 48h", "--force"} {
		if !strings.Contains((*calls)[0], want) {
			t.Errorf("renewed certificate loses %q: %s", want, (*calls)[0])
		}
	}
	if !s.db.saw("|43 |EC:P-384") || !s.db.saw("SET status='replaced'") {
		t.Error("new certificate is not saved or the old one is still active")
	}
}

func TestRenewRefusals(t *testing.T) {
	t.Run("CA failed", func(t *testing.T) {
		s := newStand(t)
		useStep(func(string) (string, error) { return "", errors.New("CA is down") })
		w := s.do(http.MethodPost, "/renew/1", url.Values{})
		if s.db.saw("INSERT INTO certificates") || !strings.HasPrefix(s.flash(w), "err: ") {
			t.Fatalf("failed renewal is reported as %q", s.flash(w))
		}
	})
	t.Run("record of a replaced file", func(t *testing.T) {
		s := newStand(t)
		s.db.cert.Serial = "7"
		calls := useStep(func(string) (string, error) { return "", nil })
		w := s.do(http.MethodPost, "/renew/1", url.Values{})
		if len(*calls) > 0 || !strings.Contains(s.flash(w), "более новый") {
			t.Fatalf("a newer certificate would be overwritten: %q", s.flash(w))
		}
	})
}

func TestUploadChecksFilesBeforeWriting(t *testing.T) {
	s := newStand(t)
	before, _ := os.ReadFile(s.crt)
	fresh, stranger := s.ca.issue(t, 50, time.Hour), s.ca.issue(t, 51, time.Hour)

	upload := func(crt, key string) *httptest.ResponseRecorder {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for k, v := range map[string]string{"csrf_token": "tok", "action": "upload", "name": "site", "domain": "site.local"} {
			mw.WriteField(k, v)
		}
		for field, content := range map[string]string{"cert_file": crt, "key_file": key} {
			f, err := mw.CreateFormFile(field, field)
			if err != nil {
				t.Fatal(err)
			}
			f.Write([]byte(content))
		}
		mw.Close()
		r := httptest.NewRequest(http.MethodPost, "/import", &body)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		sess, _ := s.h.store.Get(r, "step-ui")
		sess.Values["csrf_token"] = "tok"
		w := httptest.NewRecorder()
		s.h.ImportPost(w, r)
		return w
	}

	for name, files := range map[string][2]string{
		"key of another certificate": {fresh.crt, stranger.key},
		"not a certificate":          {"hello", fresh.key},
	} {
		w := upload(files[0], files[1])
		if after, _ := os.ReadFile(s.crt); !bytes.Equal(before, after) {
			t.Fatalf("%s: working certificate was overwritten", name)
		}
		if s.db.saw("INSERT INTO certificates") || !strings.Contains(w.Body.String(), "alert-err") {
			t.Fatalf("%s: import was accepted", name)
		}
	}

	upload(fresh.crt, fresh.key)
	if after, _ := os.ReadFile(s.crt); string(after) != fresh.crt || !s.db.saw("INSERT INTO certificates") {
		t.Fatal("valid upload was not saved")
	}
}

func TestCertificateNameStaysInsideCertsDir(t *testing.T) {
	s := newStand(t)
	for _, name := range []string{".", "..", "../x", "a/../../b", ".hidden"} {
		dir, err := s.h.newCertDir(name)
		if err != nil {
			t.Errorf("%q: %v", name, err)
			continue
		}
		if _, err := pathInCertsDir(s.h.cfg.CertsDir, dir); err != nil {
			t.Errorf("%q leads to %s", name, dir)
		}
	}
}

func TestDaysLeftCountsStartedDay(t *testing.T) {
	for left, want := range map[time.Duration]int{2 * time.Hour: 1, 25 * time.Hour: 2, -time.Hour: 0, -30 * time.Hour: -1} {
		at := time.Now().Add(left)
		if got := daysLeftVal(&at); got != want {
			t.Errorf("%s left: %d days, want %d", left, got, want)
		}
	}
}

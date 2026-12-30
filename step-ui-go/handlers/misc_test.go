package handlers

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/pquerna/otp/totp"
	appdb "step-ui/db"
	"step-ui/le"
	"step-ui/models"
)

func contextWithRoute(r *http.Request, rctx *chi.Context) context.Context {
	return context.WithValue(r.Context(), chi.RouteCtxKey, rctx)
}

func TestQRCodeHoldsTheSavedSecret(t *testing.T) {
	saved, err := totp.Generate(totp.GenerateOpts{Issuer: totpIssuer, AccountName: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := pendingTOTPKey("bob", saved.Secret())
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(key.Secret(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !totp.Validate(code, saved.Secret()) {
		t.Fatal("code from the scanned QR does not match the saved secret")
	}
}

func TestUsersReturnPath(t *testing.T) {
	for in, want := range map[string]string{
		"/admin/users/5":        "/admin/users/5",
		"/admin/users":          "/admin/users",
		"":                      "/admin/users",
		"//evil.example":        "/admin/users",
		"https://evil.example":  "/admin/users",
		"/admin/users/../../x":  "/admin/users",
		`/admin/users\evil.com`: "/admin/users",
	} {
		if got := usersReturnPath(in); got != want {
			t.Errorf("usersReturnPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDeletedUserKeepsAuthLog(t *testing.T) {
	s := newStand(t)
	s.db.row = pageRow
	if err := appdb.DeleteUser(s.h.db, 2); err != nil {
		t.Fatal(err)
	}
	if !s.db.saw("DELETE FROM users WHERE id=$1 |2") || s.db.saw("DELETE FROM auth_log") {
		t.Fatal("login history is deleted together with the user")
	}
	// Логин удалённого могут отдать новому человеку: чужие записи ему не показываем.
	created := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	u := &models.User{Username: "bob", CreatedAt: &created}
	s.db.forget()
	appdb.GetUserAuthLogs(s.h.db, u, 50)
	appdb.GetUserLoginStats(s.h.db, u)
	appdb.GetFailCount(s.h.db, u, created)
	for _, q := range s.db.queries {
		if !strings.Contains(q, "created_at >= COALESCE($2, created_at)") || !strings.Contains(q, "|bob |2026-05-01") {
			t.Errorf("history of the previous owner of the login is visible: %s", q)
		}
	}
	if len(s.db.queries) != 3 {
		t.Fatalf("queries: %d", len(s.db.queries))
	}
}

func TestLEDelete(t *testing.T) {
	const deleted = "DELETE FROM le_certificates WHERE id=$1"
	del := func(s *stand) string {
		r := httptest.NewRequest(http.MethodPost, "/le/delete/1", strings.NewReader("csrf_token=tok"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", "1")
		r = r.WithContext(contextWithRoute(r, rctx))
		sess, _ := s.h.store.Get(r, "step-ui")
		sess.Values["csrf_token"] = "tok"
		w := httptest.NewRecorder()
		s.h.LEDelete(w, r)
		return s.flash(w)
	}
	s := newStand(t)
	s.db.row = pageRow
	if got := del(s); got != "ok: Сертификат и закрытый ключ удалены" || !s.db.saw(deleted) {
		t.Fatalf("user sees %q", got)
	}
	busy := newStand(t)
	busy.db.row = pageRow
	busy.db.affected = func(q string) int64 {
		if strings.Contains(q, "IS DISTINCT FROM 'pending'") {
			return 0
		}
		return 1
	}
	if got := del(busy); !strings.HasPrefix(got, "err: ") || busy.db.saw(deleted) {
		t.Fatalf("certificate is deleted while it is being issued: %q", got)
	}
}

func TestCheckEmailRejectsHeaderInjection(t *testing.T) {
	for email, ok := range map[string]bool{
		"": true, "a@b.c": true, "a@b.c\r\nBcc: x@y.z": false, "Bob <a@b.c>": false, "nope": false,
	} {
		if got := checkEmail(email) == nil; got != ok {
			t.Errorf("checkEmail(%q) accepted=%v, want %v", email, got, ok)
		}
	}
}

func TestResetLinkIgnoresHostHeader(t *testing.T) {
	h := newTestHandler()
	h.cfg.PublicURL = "https://ca.example.com"
	r := httptest.NewRequest(http.MethodPost, "/forgot-password", nil)
	r.Host = "evil.example"
	if got := h.absoluteURL(r, "/reset-password?token=x"); got != "https://ca.example.com/reset-password?token=x" {
		t.Fatalf("reset link leads to %s", got)
	}
}

// smtpServer — почтовый сервер на одно письмо; silent молчит после соединения.
func smtpServer(t *testing.T, silent bool) (port int, mail <-chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		in := bufio.NewReader(c)
		if silent {
			in.ReadString('\n')
			return
		}
		io.WriteString(c, "220 test\r\n")
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "DATA") {
				io.WriteString(c, "354 go\r\n")
				var msg strings.Builder
				for line, err = in.ReadString('\n'); err == nil && line != ".\r\n"; line, err = in.ReadString('\n') {
					msg.WriteString(line)
				}
				got <- msg.String()
			}
			io.WriteString(c, "250 ok\r\n")
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, got
}

func TestPasswordResetMail(t *testing.T) {
	port, mail := smtpServer(t, false)
	s := &models.NotificationSettings{SMTPHost: "127.0.0.1", SMTPPort: port, SMTPSecurity: "none", SMTPFrom: "Step CA <ca@example.com>"}
	if err := sendPasswordResetMail(context.Background(), s, "bob@example.com", "https://ca/reset?token=1"); err != nil {
		t.Fatal(err)
	}
	msg := <-mail
	for _, want := range []string{`From: "Step CA" <ca@example.com>`, "To: <bob@example.com>", "Date: ", "https://ca/reset?token=1"} {
		if !strings.Contains(msg, want) {
			t.Errorf("mail has no %q:\n%s", want, msg)
		}
	}
}

func TestSilentMailServerDoesNotHang(t *testing.T) {
	port, _ := smtpServer(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	s := &models.NotificationSettings{SMTPHost: "127.0.0.1", SMTPPort: port, SMTPSecurity: "none", SMTPFrom: "ca@example.com"}
	done := make(chan error, 1)
	go func() { done <- sendPasswordResetMail(ctx, s, "bob@example.com", "x") }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("mail is reported as sent")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sending hangs on a silent server")
	}
}

func TestWebhookErrorHidesItsURL(t *testing.T) {
	s := newStand(t)
	s.db.row = pageRow
	err := s.h.sendNotification(context.Background(), "", "system.test", "info", "t", "m", nil)
	if err == nil || strings.Contains(err.Error(), webhookSecret) {
		t.Fatalf("error text: %v", err)
	}
	if !s.db.saw("INSERT INTO notification_log") || s.db.saw("|"+webhookSecret) {
		t.Fatal("failed delivery is not logged correctly")
	}
}

// Об автоматическом обновлении никто не узнает со страницы, поэтому уведомление
// о его неудаче важнее, чем о неудаче ручного.
func TestFailedAutoRenewalSendsWebhook(t *testing.T) {
	for name, tc := range map[string]struct{ enabled, free, want bool }{
		"failed renewal":          {enabled: true, free: true, want: true},
		"failure notices are off": {enabled: false, free: true},
		"already started by hand": {enabled: true, free: false},
	} {
		t.Run(name, func(t *testing.T) {
			got := make(chan notificationPayload, 5)
			hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				var p notificationPayload
				if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
					t.Errorf("webhook body: %v", err)
				}
				got <- p
			}))
			defer hook.Close()
			s := newStand(t)
			s.db.row = func(q string) []driver.Value {
				row := pageRow(q)
				switch {
				case strings.Contains(q, "FROM le_certificates"):
					row[1] = "bad_domain" // отказ ещё до обращения к Let's Encrypt
				case strings.Contains(q, "FROM notification_settings"):
					row[2], row[5] = hook.URL, tc.enabled
				}
				return row
			}
			s.db.affected = func(q string) int64 {
				if !tc.free && strings.Contains(q, "IS DISTINCT FROM 'pending'") {
					return 0
				}
				return 1
			}
			le.RunRenewal(s.h.db, s.h.processLE)
			s.db.mu.Lock()
			first := s.db.queries[0]
			s.db.mu.Unlock()
			if !strings.Contains(first, "WHERE status='pending' AND updated_at <") {
				t.Errorf("stuck certificates are not released first: %s", first)
			}
			if s.db.saw("SET status=$1,last_error=$2") != tc.free {
				t.Errorf("failure is saved in the database: %t, want %t", !tc.free, tc.free)
			}
			wait := 5 * time.Second
			if !tc.want {
				wait = 300 * time.Millisecond
			}
			select {
			case p := <-got:
				if !tc.want {
					t.Fatalf("unexpected notification: %+v", p)
				}
				if p.Type != "certificate.renew_failed" || p.Severity != "error" || p.Meta["domain"] != "bad_domain" {
					t.Fatalf("notification: %+v", p)
				}
			case <-time.After(wait):
				if tc.want {
					t.Fatal("nobody is told that the renewal failed")
				}
			}
		})
	}
}

func TestCheckNotifications(t *testing.T) {
	ok := models.NotificationSettings{WebhookEnabled: true, WebhookURL: "https://hook.local/x", SMTPPort: 587}
	if err := checkNotifications(&ok); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]models.NotificationSettings{
		"local path instead of URL": {WebhookEnabled: true, WebhookURL: "/x", SMTPPort: 587},
		"file scheme":               {WebhookEnabled: true, WebhookURL: "file:///etc/passwd", SMTPPort: 587},
		"port out of range":         {SMTPPort: 70000},
		"bad sender":                {SMTPEnabled: true, SMTPHost: "h", SMTPFrom: "nope", SMTPPort: 587},
	} {
		if checkNotifications(&s) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBackupArchive(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "db", "data"), []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "a.tgz")
	if err := writeDirTGZ(src, target); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for tr := tar.NewReader(gr); ; {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		got[hdr.Name] = string(raw)
	}
	if len(got) != 2 || got["db/data"] != "content" {
		t.Fatalf("archive: %v", got)
	}
}

// Неполный бэкап хуже отказа: о потере узнают только при восстановлении.
func TestIncompleteBackupFails(t *testing.T) {
	dir := t.TempDir()
	if writeDirTGZ(filepath.Join(dir, "missing"), filepath.Join(dir, "a.tgz")) == nil {
		t.Error("missing folder is reported as saved")
	}
	if writeBundleTGZ(filepath.Join(dir, "b.tgz"), []string{filepath.Join(dir, "missing.sql")}) == nil {
		t.Error("bundle without the database dump is reported as complete")
	}

	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	h := newTestHandler()
	h.cfg.DatabaseURL = "postgres://u:p@127.0.0.1:1/db"
	if _, _, err := h.buildBackupBundle(context.Background()); err == nil {
		t.Error("backup without the database succeeded")
	}
	if left, _ := os.ReadDir(tmp); len(left) > 0 {
		t.Errorf("temporary files with secrets are left behind: %v", left)
	}
}

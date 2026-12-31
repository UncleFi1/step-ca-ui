package handlers

import (
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"step-ui/le"
	"step-ui/models"
)

const (
	secretToken   = "cf-secret-token"
	webhookSecret = "hook-secret"
	winCodeSecret = "00112233445566778899aabbccddeeff"
)

// pageRow отвечает на запросы страниц: один пользователь и по одной записи.
func pageRow(q string) []driver.Value {
	now := time.Now()
	switch {
	case strings.Contains(q, "FROM users WHERE id=$1"):
		return []driver.Value{int64(1), "admin", "$2a$10$x", "admin", true, now, now, "10.0.0.1", "", "", "auto", false, "", "", nil, "", false, false}
	case strings.HasPrefix(q, "SELECT id,username,password_hash"):
		return []driver.Value{int64(2), "bob", "x", "viewer", true, now, nil, nil, true}
	case strings.HasPrefix(q, "SELECT COALESCE((SELECT require_2fa"):
		return []driver.Value{"manager"}
	case strings.Contains(q, "COUNT("):
		row := make([]driver.Value, strings.Count(q, "COUNT("))
		for i := range row {
			row[i] = int64(3)
		}
		return row
	case strings.Contains(q, "FROM le_settings"):
		return []driver.Value{int64(1), "a@b.c", "cloudflare", secretToken, "", "", "", "", now}
	case strings.Contains(q, "FROM le_certificates"):
		return []driver.Value{int64(1), "le.example.com", "a@b.c", "http01", "/x/certificate.crt", "/x/private.key", now, now.Add(time.Hour), true, "error", "boom", now, now}
	case strings.Contains(q, "FROM notification_settings"):
		return []driver.Value{int64(1), true, "http://127.0.0.1:1/" + webhookSecret, true, int64(30), true, true, true, "smtp.local", int64(587), "starttls", "u", "smtp-pass", "a@b.c", now}
	case strings.HasPrefix(q, "SELECT id,name,domain"):
		return []driver.Value{int64(1), "site", "site.local", "", "", now, now.Add(time.Hour), "42", "active", "EC:P-256", now}
	case strings.Contains(q, "FROM win_machines"):
		return []driver.Value{"m1", "srv01.company.local", "portal.local", "active", int64(8760), true, "Default Web Site", "c1", "", "42", "", "", "", now.Add(time.Hour), now, "10.0.0.7", "Windows Server 2022", "IIS: нет сайта"}
	case strings.Contains(q, "FROM win_codes"):
		return []driver.Value{"c1", winCodeSecret, "admin", now.Add(time.Hour)}
	case strings.HasPrefix(q, "SELECT id, username, role, is_active, expires_at"):
		return []driver.Value{int64(3), "guest", "viewer", true, now, now, "note"}
	case strings.HasPrefix(q, "SELECT id,username,ip,success"):
		return []driver.Value{int64(1), "admin", "10.0.0.1", true, "Audit: x", now}
	}
	return nil
}

// Шаблоны собираются при запуске, а падают только при показе. Поэтому открываем
// каждую страницу целиком.
func TestAllPagesRender(t *testing.T) {
	s := newStand(t)
	s.db.cert = nil
	s.db.row = pageRow
	h := s.h
	pages := map[string]http.HandlerFunc{
		"/": h.Home, "/dashboard": h.Dashboard, "/certificates": h.Certificates, "/certificates/1": h.CertificateDetails,
		"/history": h.History, "/provisioners": h.Provisioners, "/issue": h.IssueGet, "/windows": h.WindowsGet, "/import": h.ImportGet,
		"/le": h.LEDashboard, "/le/issue": h.LEIssueGet, "/le/settings": h.LESettingsGet, "/le/logs": h.LELogs,
		"/profile": h.ProfileGet, "/profile/2fa": h.Profile2FAGet,
		"/admin": h.AdminGet, "/admin/users": h.Users, "/admin/users/1": h.UserProfile, "/admin/users-temp": h.AdminUsersTempGet,
		"/admin/activity": h.AdminActivityGet, "/admin/security": h.SecurityLog, "/admin/console": h.AdminConsoleGet,
		"/admin/about": h.AdminAboutGet, "/admin/integrity": h.AdminIntegrityGet, "/admin/backup": h.AdminBackupGet,
		"/admin/notifications": h.AdminNotificationsGet,
		"/login":               h.LoginGet, "/forgot-password": h.ForgotPasswordGet, "/reset-password": h.ResetPasswordGet,
	}
	for path, handler := range pages {
		t.Run(path, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", "1")
			r = r.WithContext(contextWithRoute(r, rctx))
			sess, _ := h.store.Get(r, "step-ui")
			sess.Values["user_id"], sess.Values["username"], sess.Values["role"] = 1, "admin", "admin"
			sess.AddFlash(models.FlashMsg{Type: "err", Text: "сообщение после редиректа"})

			w := httptest.NewRecorder()
			handler(w, r)
			html := w.Body.String()
			if !strings.Contains(html, "</html>") {
				t.Fatalf("status %d, page is cut off:\n%.300s", w.Code, html)
			}
			if path != "/forgot-password" && path != "/reset-password" {
				if n := strings.Count(html, "сообщение после редиректа"); n != 1 {
					t.Errorf("message is shown %d times, want once", n)
				}
			}
			if strings.Contains(html, "База данных не ответила") {
				t.Error("page reports a database error")
			}
			for _, secret := range []string{secretToken, "smtp-pass", winCodeSecret} {
				if strings.Contains(html, secret) {
					t.Errorf("page contains the secret %q", secret)
				}
			}
		})
	}
}

func TestHistoryIgnoresUnknownActions(t *testing.T) {
	s := newStand(t)
	s.db.row = pageRow
	w := httptest.NewRecorder()
	s.h.History(w, httptest.NewRequest(http.MethodGet, "/history?action=renew&action=%3Cimg+src%3Dx%3E", nil))
	if html := w.Body.String(); !strings.Contains(html, `"renew"`) || strings.Contains(html, "img src") || strings.Contains(html, "img") && strings.Contains(html, "src=x") {
		t.Fatal("unknown action reached the page")
	}
}

func TestDatabaseErrorIsVisible(t *testing.T) {
	s := newStand(t)
	s.h.db.Close()
	for name, handler := range map[string]http.HandlerFunc{"certificates": s.h.Certificates, "users": s.h.Users, "le": s.h.LEDashboard} {
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if !strings.Contains(w.Body.String(), "База данных не ответила") {
			t.Errorf("%s: empty list is shown as if everything is fine", name)
		}
	}
}

func TestLEDomainCannotEscapeFolder(t *testing.T) {
	for _, tt := range []struct {
		domain, provider, want string
	}{
		{"Example.COM.", "http01", "example.com"},
		{"*.example.com", "cloudflare", "*.example.com"},
		{"xn--e1afmkfd.xn--p1ai", "http01", "xn--e1afmkfd.xn--p1ai"},
		{"*.example.com", "http01", ""},
		{"../../etc", "http01", ""},
		{"a/b.com", "http01", ""},
		{"localhost", "http01", ""},
		{"", "http01", ""},
		{"example.com", "route53", ""},
	} {
		got, err := le.CheckDomain(tt.domain, tt.provider)
		if got != tt.want || (err == nil) != (tt.want != "") {
			t.Errorf("CheckDomain(%q, %q) = %q, %v; want %q", tt.domain, tt.provider, got, err, tt.want)
		}
	}
}

package middleware

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/sessions"
	"step-ui/models"
	"step-ui/security"
)

func TestResolveClientIP(t *testing.T) {
	const proxies = "10.0.0.0/8, 192.168.1.5"
	tests := []struct {
		name, remote, xff, realIP, trusted, want string
	}{
		{"port is dropped", "192.0.2.17:64521", "", "", "", "192.0.2.17"},
		{"ipv6 port is dropped", "[2001:db8::1]:443", "", "", "", "2001:db8::1"},
		{"headers ignored without proxies", "192.0.2.17:1", "1.2.3.4", "5.6.7.8", "", "192.0.2.17"},
		{"headers ignored from untrusted peer", "192.0.2.17:1", "1.2.3.4", "", proxies, "192.0.2.17"},
		{"client behind trusted proxy", "10.0.0.2:1", "203.0.113.9", "", proxies, "203.0.113.9"},
		{"spoofed left part is ignored", "10.0.0.2:1", "1.2.3.4, 203.0.113.9", "", proxies, "203.0.113.9"},
		{"chain of trusted proxies", "10.0.0.2:1", "203.0.113.9, 192.168.1.5", "", proxies, "203.0.113.9"},
		{"garbage after client stops the walk", "10.0.0.2:1", "1.2.3.4, junk", "", proxies, "10.0.0.2"},
		{"X-Real-IP from trusted proxy", "10.0.0.2:1", "", "203.0.113.9", proxies, "203.0.113.9"},
		{"trusted proxy without headers", "10.0.0.2:1", "", "", proxies, "10.0.0.2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tt.remote
			if tt.xff != "" {
				r.Header.Set("X-Forwarded-For", tt.xff)
			}
			if tt.realIP != "" {
				r.Header.Set("X-Real-IP", tt.realIP)
			}
			if got := resolveClientIP(r, ParseTrustedProxies(tt.trusted)); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseTrustedProxiesSkipsInvalid(t *testing.T) {
	if got := ParseTrustedProxies("nope, 10.0.0.1 ,,172.16.0.0/12"); len(got) != 2 {
		t.Fatalf("got %v, want two valid entries", got)
	}
}

// Новый порт и поддельный X-Forwarded-For не должны обнулять счётчик попыток.
func TestLoginLimiterCannotBeBypassed(t *testing.T) {
	const ip = "198.51.100.77"
	security.RL.Clear(ip)
	defer security.RL.Clear(ip)

	blocked := false
	h := ClientIP(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blocked = security.RL.IsBlocked(r.RemoteAddr)
		security.RL.Register(r.RemoteAddr)
	}))
	for i := 0; i <= security.LimitCount; i++ {
		if blocked {
			t.Fatalf("blocked too early, attempt %d", i)
		}
		r := httptest.NewRequest(http.MethodPost, "/login", nil)
		r.RemoteAddr = fmt.Sprintf("%s:%d", ip, 40000+i)
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("1.1.1.%d", i))
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	if !blocked {
		t.Fatal("limiter was bypassed by changing port and X-Forwarded-For")
	}
}

func TestRequireLoginChecksCurrentUserState(t *testing.T) {
	active := func(role string) UserLookup {
		return func(id int) (*models.User, error) {
			return &models.User{ID: id, Username: "u", Role: role, IsActive: true, PasswordHash: "hash"}, nil
		}
	}
	tests := []struct {
		name       string
		cookieRole string
		lookup     UserLookup
		wantCode   int
		wantKept   bool // сессия остаётся рабочей
	}{
		{"active user", "admin", active("admin"), http.StatusOK, true},
		{"blocked user", "admin", func(id int) (*models.User, error) {
			return &models.User{ID: id, Role: "admin", IsActive: false, PasswordHash: "hash"}, nil
		}, http.StatusFound, false},
		{"password was changed", "admin", func(id int) (*models.User, error) {
			return &models.User{ID: id, Role: "admin", IsActive: true, PasswordHash: "new hash"}, nil
		}, http.StatusFound, false},
		{"deleted user", "admin", func(int) (*models.User, error) { return nil, sql.ErrNoRows }, http.StatusFound, false},
		{"database error", "admin", func(int) (*models.User, error) { return nil, errors.New("db down") }, http.StatusServiceUnavailable, true},
		{"role was lowered", "admin", active("viewer"), http.StatusForbidden, true},
		{"role was raised", "viewer", active("admin"), http.StatusOK, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))
			r := httptest.NewRequest(http.MethodGet, "/admin", nil)
			sess, _ := store.Get(r, "step-ui")
			sess.Values["user_id"] = 7
			sess.Values["role"] = tt.cookieRole
			sess.Values[PasswordKey] = security.PasswordFingerprint("hash")
			sess.Values["last_activity"] = time.Now().Unix()

			w := httptest.NewRecorder()
			ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
			RequireLogin(store, tt.lookup)(RequireRole("admin", store)(ok)).ServeHTTP(w, r)

			if w.Code != tt.wantCode {
				t.Fatalf("status %d, want %d", w.Code, tt.wantCode)
			}
			if _, kept := sess.Values["user_id"]; kept != tt.wantKept {
				t.Fatalf("session kept=%v, want %v", kept, tt.wantKept)
			}
			if tt.wantCode == http.StatusFound && (w.Header().Get("Location") != "/login" || w.Header().Get("Set-Cookie") == "") {
				t.Fatalf("session cookie was not reset: %v", w.Header())
			}
		})
	}
}

func TestIssuedPasswordOpensOnlyChangePage(t *testing.T) {
	must := true
	lookup := func(id int) (*models.User, error) {
		return &models.User{ID: id, Role: "admin", IsActive: true, PasswordHash: "hash", MustChangePassword: must}, nil
	}
	visit := func(method, path string) *httptest.ResponseRecorder {
		store := sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))
		r := httptest.NewRequest(method, path, nil)
		sess, _ := store.Get(r, "step-ui")
		sess.Values["user_id"], sess.Values[PasswordKey] = 7, security.PasswordFingerprint("hash")
		w := httptest.NewRecorder()
		RequireLogin(store, lookup)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTeapot)
		})).ServeHTTP(w, r)
		return w
	}
	for _, tt := range []struct{ method, path string }{
		{"GET", "/"}, {"GET", "/api/status"}, {"GET", "/download/key/1"}, {"POST", "/issue"}, {"POST", "/profile"}, {"GET", "/change-password/"},
	} {
		if w := visit(tt.method, tt.path); w.Code != http.StatusSeeOther || w.Header().Get("Location") != ChangePasswordPath {
			t.Errorf("%s %s is open with an issued password: %d", tt.method, tt.path, w.Code)
		}
	}
	if w := visit("GET", ChangePasswordPath); w.Code != http.StatusTeapot {
		t.Fatalf("the change page is not reachable: %d", w.Code)
	}
	must = false
	if w := visit("GET", "/"); w.Code != http.StatusTeapot {
		t.Fatalf("own password must open everything: %d", w.Code)
	}
}

func TestRequired2FAOpensOnlyItsSetup(t *testing.T) {
	user := models.User{Role: "admin", IsActive: true, PasswordHash: "hash", MustEnable2FA: true}
	visit := func(path string) (int, string) {
		store := sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))
		r := httptest.NewRequest(http.MethodGet, path, nil)
		sess, _ := store.Get(r, "step-ui")
		sess.Values["user_id"], sess.Values[PasswordKey] = 7, SessionMark(&models.User{PasswordHash: "hash"})
		w := httptest.NewRecorder()
		RequireLogin(store, func(int) (*models.User, error) { u := user; return &u, nil })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTeapot)
		})).ServeHTTP(w, r)
		return w.Code, w.Header().Get("Location")
	}
	for path, want := range map[string]string{
		"/": TwoFAPath, "/api/status": TwoFAPath, "/profile": TwoFAPath, "/profile/2fax": TwoFAPath, ChangePasswordPath: TwoFAPath,
		TwoFAPath: "", TwoFAPath + "/qr": "", TwoFAPath + "/confirm": "",
	} {
		if code, to := visit(path); to != want || (want == "") != (code == http.StatusTeapot) {
			t.Errorf("%s: %d to %q, want %q", path, code, to, want)
		}
	}
	// Сначала свой пароль, потом 2FA: иначе страницы отправляли бы друг к другу по кругу.
	user.MustChangePassword = true
	if code, _ := visit(ChangePasswordPath); code != http.StatusTeapot {
		t.Errorf("password page is closed: %d", code)
	}
	if _, to := visit(TwoFAPath); to != ChangePasswordPath {
		t.Errorf("2FA before the own password: %q", to)
	}
	// Новая 2FA закрывает сессии, открытые без неё.
	user = models.User{Role: "admin", IsActive: true, PasswordHash: "hash", TOTPEnabled: true, TOTPSecret: "SECRET"}
	if _, to := visit("/"); to != "/login" {
		t.Errorf("old session survives new 2FA: %q", to)
	}
}

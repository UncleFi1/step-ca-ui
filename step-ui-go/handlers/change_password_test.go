package handlers

import (
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	appdb "step-ui/db"
	mw "step-ui/middleware"
	"step-ui/security"
)

const (
	issuedPassword = "Issued-Pass-77"
	ownPassword    = "Tr4ktor-Lampa!"
)

// passwordStand — стенд с пользователем bob (id=1), пароль которого выдан.
func passwordStand(t *testing.T) (*stand, *bool) {
	s := newStand(t)
	hash, must := security.HashPassword(issuedPassword), true
	s.db.row = func(q string) []driver.Value {
		row := pageRow(q)
		if strings.Contains(q, "FROM users WHERE id=$1") {
			row[1], row[2], row[len(row)-1] = "bob", hash, must
		}
		return row
	}
	return s, &must
}

func (s *stand) submit(handler http.HandlerFunc, path string, form url.Values) (*httptest.ResponseRecorder, map[interface{}]interface{}) {
	form.Set("csrf_token", "tok")
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sess, _ := s.h.store.Get(r, "step-ui")
	sess.Values["csrf_token"], sess.Values["user_id"], sess.Values["username"] = "tok", 1, "bob"
	s.db.forget()
	w := httptest.NewRecorder()
	handler(w, r)
	return w, sess.Values
}

const passwordUpdate = "UPDATE users SET password_hash=$1, must_change_password=$2 WHERE id=$3"

// updatedHash возвращает записанный хэш, флаг и id или "".
func (s *stand) updatedHash() (hash, rest string) {
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	for _, q := range s.db.queries {
		if strings.HasPrefix(q, passwordUpdate) {
			parts := strings.SplitN(strings.TrimPrefix(q, passwordUpdate+" |"), " |", 2)
			return parts[0], parts[1]
		}
	}
	return "", ""
}

func TestFirstPasswordChange(t *testing.T) {
	s, must := passwordStand(t)
	send := func(pw, confirm string) (string, string, map[interface{}]interface{}) {
		w, sess := s.submit(s.h.ChangePasswordPost, mw.ChangePasswordPath, url.Values{"new_password": {pw}, "confirm_password": {confirm}})
		return s.flash(w), w.Header().Get("Location"), sess
	}
	for _, tt := range []struct{ pw, confirm, text string }{
		{ownPassword, ownPassword + "x", "не совпадают"},
		{"Admin123!", "Admin123!", "короче"},
		{issuedPassword, issuedPassword, "совпадает с текущим"},
		{"Bob-Traktor-77", "Bob-Traktor-77", "логин"},
	} {
		text, to, _ := send(tt.pw, tt.confirm)
		if hash, _ := s.updatedHash(); hash != "" || to != mw.ChangePasswordPath || !strings.Contains(text, tt.text) {
			t.Errorf("%q: saved=%v, to=%s, user sees %q", tt.pw, hash != "", to, text)
		}
	}

	text, to, sess := send(ownPassword, ownPassword)
	hash, rest := s.updatedHash()
	if !security.VerifyPassword(ownPassword, hash) || rest != "false |1" || to != "/" || !strings.HasPrefix(text, "ok: ") {
		t.Fatalf("password is not saved: rest=%q to=%s text=%q", rest, to, text)
	}
	if sess[mw.PasswordKey] != security.PasswordFingerprint(hash) {
		t.Fatal("user is logged out after setting the password")
	}
	if s.db.saw(ownPassword) {
		t.Fatal("the password itself reached the database or the log")
	}

	// Со своим паролем эта страница не должна менять его без ввода текущего.
	*must = false
	if _, to, _ := send(ownPassword, ownPassword); to != "/" {
		t.Fatalf("redirect to %s", to)
	}
	if hash, _ := s.updatedHash(); hash != "" {
		t.Fatal("password is changed without the current one")
	}
}

func TestChangePasswordPage(t *testing.T) {
	s, must := passwordStand(t)
	open := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, mw.ChangePasswordPath, nil)
		sess, _ := s.h.store.Get(r, "step-ui")
		sess.Values["user_id"], sess.Values["username"] = 1, "bob"
		w := httptest.NewRecorder()
		s.h.ChangePasswordGet(w, r)
		return w
	}
	html := open().Body.String()
	for _, part := range []string{"</html>", `name="new_password"`, `name="csrf_token" value="`, "Не короче 12 символов", `var login = "bob"`} {
		if !strings.Contains(html, part) {
			t.Errorf("page has no %q", part)
		}
	}
	*must = false
	if w := open(); w.Header().Get("Location") != "/" {
		t.Fatal("the page must be closed for users with their own password")
	}
}

func TestWhoseChoiceThePasswordIs(t *testing.T) {
	s, must := passwordStand(t)
	*must = false

	s.submit(s.h.ProfilePost, "/profile", url.Values{"action": {"change_password"},
		"current_password": {issuedPassword}, "new_password": {ownPassword}, "confirm_password": {ownPassword}})
	if _, rest := s.updatedHash(); rest != "false |1" {
		t.Errorf("own change in the profile: %q", rest)
	}
	reset := func(uid string) string {
		s.submit(s.h.UsersPost, "/admin/users", url.Values{"action": {"reset_password"}, "uid": {uid}, "new_password": {ownPassword}})
		_, rest := s.updatedHash()
		return rest
	}
	if got := reset("2"); got != "true |2" {
		t.Errorf("reset by an administrator: %q", got)
	}
	if got := reset("1"); got != "false |1" {
		t.Errorf("administrator resets own password: %q", got)
	}
	s.submit(s.h.UsersPost, "/admin/users", url.Values{"action": {"create"}, "username": {"alice"}, "password": {ownPassword}, "role": {"viewer"}})
	if !s.db.saw("must_change_password) VALUES ($1,$2,$3,true,true) |alice") {
		t.Error("a new user is not asked to change the password")
	}
}

func TestInitialAdminPasswordMustBeReplaced(t *testing.T) {
	const flag = "UPDATE users SET must_change_password=true WHERE id=$1 |1"
	for _, tt := range []struct {
		name, current string
		initial       []string
		want          bool
	}{
		{"password from the installer", "installerPass12", []string{"installerPass12", "Admin123!"}, true},
		{"default password", "Admin123!", []string{"", "Admin123!"}, true},
		{"own password", ownPassword, []string{"installerPass12", "Admin123!"}, false},
	} {
		s := newStand(t)
		hash := security.HashPassword(tt.current)
		s.db.row = func(string) []driver.Value { return []driver.Value{int64(1), hash} }
		if err := appdb.RequireOwnAdminPassword(s.h.db, tt.initial...); err != nil {
			t.Fatal(err)
		}
		if s.db.saw(flag) != tt.want {
			t.Errorf("%s: flag set=%v, want %v", tt.name, !tt.want, tt.want)
		}
	}
}

func TestRehashKeepsTheFlag(t *testing.T) {
	s := newStand(t)
	if err := appdb.RehashUserPassword(s.h.db, 1, "hash"); err != nil {
		t.Fatal(err)
	}
	if s.db.saw("must_change_password") {
		t.Fatal("rehash at login clears the request to change the password")
	}
}

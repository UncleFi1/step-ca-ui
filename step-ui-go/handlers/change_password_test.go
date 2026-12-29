package handlers

import (
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	appdb "step-ui/db"
	mw "step-ui/middleware"
	"step-ui/models"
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
			row[1], row[2], row[16] = "bob", hash, must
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

const passwordUpdate = "UPDATE users SET password_hash=$1, must_change_password=false WHERE id=$2"

// passwordReset — пароль задан без знания прежнего. Он закрывает терминал сервера.
const passwordReset = "UPDATE users SET password_hash=$1, must_change_password=$2, terminal_hold=true WHERE id=$3"

// savedHash возвращает хэш, записанный запросом query, и остальные его значения или "".
func (s *stand) savedHash(query string) (hash, rest string) {
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	for _, q := range s.db.queries {
		if strings.HasPrefix(q, query) {
			parts := strings.SplitN(strings.TrimPrefix(q, query+" |"), " |", 2)
			return parts[0], parts[1]
		}
	}
	return "", ""
}

func (s *stand) updatedHash() (hash, rest string) { return s.savedHash(passwordUpdate) }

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
	if !security.VerifyPassword(ownPassword, hash) || rest != "1" || to != "/" || !strings.HasPrefix(text, "ok: ") {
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
	if _, rest := s.updatedHash(); rest != "1" {
		t.Errorf("own change in the profile: %q", rest)
	}
	reset := func(uid string) (rest, text string) {
		w, _ := s.submit(s.h.UsersPost, "/admin/users", url.Values{"action": {"reset_password"}, "uid": {uid}, "new_password": {ownPassword}})
		_, rest = s.savedHash(passwordReset)
		return rest, s.flash(w)
	}
	if got, _ := reset("2"); got != "true |2" {
		t.Errorf("reset by an administrator: %q", got)
	}
	// Иначе чужая открытая сессия сменила бы пароль, не зная прежнего.
	if got, text := reset("1"); got != "" || s.db.saw("SET password_hash") || !strings.Contains(text, "в профиле") {
		t.Errorf("administrator resets own password without the current one: %q, %q", got, text)
	}
	s.submit(s.h.UsersPost, "/admin/users", url.Values{"action": {"create"}, "username": {"alice"}, "password": {ownPassword}, "role": {"viewer"}})
	if !s.db.saw("must_change_password) VALUES ($1,$2,$3,true,true) |alice") {
		t.Error("a new user is not asked to change the password")
	}
	for role, asked := range map[string]string{"admin": "true", "manager": "false", "viewer": "false"} {
		s.submit(s.h.AdminUsersTempPost, "/admin/users-temp", url.Values{"role": {role}, "note": {"for " + role}})
		if !s.db.saw("must_change_password)") || !s.db.saw("|for "+role+" |"+asked) {
			t.Errorf("temporary %s: asked to change the password is not %s", role, asked)
		}
		s.submit(s.h.UsersPost, "/admin/users", url.Values{"action": {"change_role"}, "uid": {"2"}, "role": {role}})
		if !s.db.saw("OR ($3 AND COALESCE(is_temporary, false)") || !s.db.saw("|"+role+" |2 |"+asked) {
			t.Errorf("temporary user becomes %s: asked to change the password is not %s", role, asked)
		}
	}
}

func TestInitialAdminPasswordMustBeReplaced(t *testing.T) {
	// Второе значение закрывает терминал сервера: пароль по умолчанию знает кто угодно.
	const flag = "UPDATE users SET must_change_password=true, terminal_hold=terminal_hold OR $2 WHERE id=$1 |1 |"
	for _, tt := range []struct {
		name, current string
		initial       []string
		want          string
	}{
		{"password from the installer", "installerPass12", []string{"installerPass12", "Admin123!"}, flag + "false"},
		{"default password", "Admin123!", []string{"", "Admin123!"}, flag + "true"},
		{"default password in .env", "Admin123!", []string{"Admin123!", "Admin123!"}, flag + "true"},
		{"own password", ownPassword, []string{"installerPass12", "Admin123!"}, ""},
	} {
		s := newStand(t)
		hash := security.HashPassword(tt.current)
		s.db.row = func(string) []driver.Value { return []driver.Value{int64(1), hash} }
		if err := appdb.RequireOwnAdminPassword(s.h.db, tt.initial...); err != nil {
			t.Fatal(err)
		}
		if s.db.saw("UPDATE users") != (tt.want != "") || !s.db.saw(tt.want) {
			t.Errorf("%s: no query %q", tt.name, tt.want)
		}
		// Уже отмеченных тоже проверяем: им мог достаться пароль по умолчанию.
		if s.db.saw("NOT must_change_password") {
			t.Errorf("%s: some administrators are skipped", tt.name)
		}
	}

	// При обновлении столбец должен появиться раньше, чем к нему обратятся.
	s := newStand(t)
	hash := security.HashPassword("Admin123!")
	s.db.row = func(q string) []driver.Value {
		if strings.HasPrefix(q, "SELECT id,password_hash FROM users") {
			return []driver.Value{int64(1), hash}
		}
		return pageRow(q)
	}
	if err := appdb.InitSchema(s.h.db); err != nil {
		t.Fatal(err)
	}
	for _, q := range s.db.queries {
		if strings.Contains(q, "terminal_hold") {
			if !strings.Contains(q, "ADD COLUMN IF NOT EXISTS terminal_hold") {
				t.Errorf("the column is used before it is added: %s", q)
			}
			break
		}
	}
	if !s.db.saw(flag + "true") {
		t.Error("the default password is not checked at startup")
	}
}

// checkForm отправляет форму смены пароля в профиле и возвращает сообщение на экране.
func (s *stand) checkForm(current string) string {
	w, _ := s.submit(s.h.ProfilePost, "/profile", url.Values{"action": {"change_password"},
		"current_password": {current}, "new_password": {ownPassword}, "confirm_password": {ownPassword}})
	return s.flash(w)
}

func freshTries(t *testing.T) {
	real := codeTries
	codeTries = security.NewRateLimiter(security.LimitCount, security.LimitWindow, security.BlockTime)
	t.Cleanup(func() { codeTries = real })
}

func TestCurrentPasswordCannotBeGuessedInProfile(t *testing.T) {
	freshTries(t)
	s, _ := passwordStand(t)
	for i := 0; i < security.LimitCount; i++ {
		if text := s.checkForm("guess-77"); text != "err: Неверный текущий пароль" {
			t.Fatalf("attempt %d: %q", i+1, text)
		}
		if !s.db.saw("|bob |") || !s.db.saw("Password change: Неверный текущий пароль") || s.db.saw("guess-77") {
			t.Fatal("the refusal is not logged or the log has the password")
		}
	}
	if text := s.checkForm(issuedPassword); !strings.Contains(text, "подождите 15 минут") || s.db.saw(passwordUpdate) {
		t.Errorf("guessing is not stopped: %q", text)
	}
	codeTries.Clear("1")
	if text := s.checkForm(issuedPassword); !strings.HasPrefix(text, "ok: ") {
		t.Errorf("the right password does not work: %q", text)
	}
}

func TestParallelGuessesAreCounted(t *testing.T) {
	freshTries(t)
	s := newStand(t)
	user := &models.User{ID: 1, PasswordHash: security.HashPassword(ownPassword)}
	var checked atomic.Int32
	var all sync.WaitGroup
	for i := 0; i < 4*security.LimitCount; i++ {
		all.Add(1)
		go func() {
			defer all.Done()
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("current_password=guess"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if s.h.checkOwnPassword(r, user) != codesBlocked {
				checked.Add(1)
			}
		}()
	}
	all.Wait()
	if n := checked.Load(); n != security.LimitCount {
		t.Errorf("%d passwords were checked at once, the limit is %d", n, security.LimitCount)
	}
}

func TestLoginWithCommaIsRefused(t *testing.T) {
	s := newStand(t)
	s.db.row = pageRow
	w, _ := s.submit(s.h.UsersPost, "/admin/users", url.Values{"action": {"create"}, "username": {"a,b"}, "password": {ownPassword}, "role": {"admin"}})
	if text := s.flash(w); !strings.Contains(text, "запятой") || s.db.saw("INSERT INTO users") {
		t.Errorf("created: %q", text)
	}
	rename := func(name string) string {
		w, _ := s.submit(s.h.ProfilePost, "/profile", url.Values{"action": {"update_info"}, "username": {name}, "display_name": {"Bob"}})
		return s.flash(w)
	}
	if text := rename("bob,admin"); !strings.Contains(text, "запятой") || s.db.saw("UPDATE users") {
		t.Errorf("renamed: %q", text)
	}
	if rename("bobby"); !s.db.saw("|bobby |") {
		t.Error("an ordinary login is refused")
	}
	// Логин с запятой мог появиться в прежних версиях, остальной профиль он менять не мешает.
	form := url.Values{"action": {"update_info"}, "username": {"old,name"}, "display_name": {"Bob"}, "csrf_token": {"tok"}}
	r := httptest.NewRequest(http.MethodPost, "/profile", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sess, _ := s.h.store.Get(r, "step-ui")
	sess.Values["csrf_token"], sess.Values["user_id"], sess.Values["username"] = "tok", 1, "old,name"
	if s.h.ProfilePost(httptest.NewRecorder(), r); !s.db.saw("|old,name |") {
		t.Error("a user with a comma in the login cannot change the profile")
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

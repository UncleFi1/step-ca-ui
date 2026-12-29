package handlers

import (
	"database/sql/driver"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	appdb "step-ui/db"
	"step-ui/security"
)

const (
	recoveryCode = "A1B2C3-D4E5F6-A7B8C9"
	enable2FA    = "UPDATE users SET totp_enabled=true"
	disable2FA   = "UPDATE users SET totp_enabled=false"
)

// newLoginStand — тот же стенд, но без перехода по редиректам и со своим счётчиком входов.
func newLoginStand(t *testing.T) *terminalStand {
	s := newTerminalStand(t)
	s.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	security.RL.Clear("127.0.0.1")
	t.Cleanup(func() { security.RL.Clear("127.0.0.1") })
	return s
}

// newBrowser забывает cookie: дальше запросы идут как из другого браузера.
func (s *terminalStand) newBrowser() {
	jar, _ := cookiejar.New(nil)
	s.client.Jar = jar
	s.get("/test-csrf")
}

func (s *terminalStand) post(path string, form url.Values) (location, html string) {
	s.t.Helper()
	form.Set("csrf_token", "tok")
	resp, err := s.client.PostForm(s.server.URL+path, form)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.Header.Get("Location"), string(body)
}

// login вводит пароль и второй фактор и возвращает, куда отправили и что написано на странице входа.
func (s *terminalStand) login(field, value string) (location, page string) {
	s.t.Helper()
	s.newBrowser()
	if to, _ := s.post("/login", url.Values{"username": {"admin"}, "password": {ownPassword}}); to != "/login" {
		s.t.Fatalf("password alone leads to %s", to)
	}
	if !strings.Contains(s.get("/login"), `name="totp_code"`) {
		s.t.Fatal("the code is not asked")
	}
	location, _ = s.post("/login", url.Values{field: {value}})
	if location == "/login" {
		page = s.get("/login")
	}
	return location, page
}

func TestLoginWithCode(t *testing.T) {
	s := newLoginStand(t)
	code := s.code()
	previous, err := totp.GenerateCode(s.secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if to, page := s.login("totp_code", "000000"); to != "/login" || !strings.Contains(page, "Неверный код 2FA. Осталось попыток: 4") {
		t.Errorf("wrong code: to %s", to)
	}
	if to, _ := s.login("totp_code", code[:3]+" "+code[3:]); to != "/" {
		t.Fatalf("right code leads to %s", to)
	}
	if html := s.get("/admin/console"); !strings.Contains(html, "terminalForm") {
		t.Fatal("not logged in after the right code")
	}
	if to, page := s.login("totp_code", code); to != "/login" || !strings.Contains(page, "уже использован") {
		t.Errorf("the same code again: to %s", to)
	}
	if to, _ := s.login("totp_code", previous); to != "/login" {
		t.Error("an older code works after a newer one")
	}
	// Для терминала нужен следующий код, даже если вошли только что.
	s.get("/test-login")
	if ticket, problem := s.open(code, "tok"); ticket != "" || !strings.Contains(problem, "уже использован") {
		t.Errorf("the login code opens the terminal: %q", problem)
	}
	if s.db.saw(code) {
		t.Error("the code is in the log")
	}
}

func TestCodeGuessingIsLimitedPerUser(t *testing.T) {
	s := newLoginStand(t)
	for i := 0; i < security.LimitCount; i++ {
		s.login("totp_code", "000000")
		security.RL.Clear("127.0.0.1") // будто каждый раз новый адрес
	}
	if to, page := s.login("totp_code", s.code()); to != "/login" || !strings.Contains(page, "подождите 15 минут") {
		t.Errorf("guessing from many addresses is not stopped: to %s", to)
	}
	s.recovery = security.HashPassword(recoveryCode)
	if to, _ := s.login("recovery_code", recoveryCode); to != "/login" {
		t.Error("recovery codes can still be guessed")
	}
}

func TestLoginWithRecoveryCode(t *testing.T) {
	s := newLoginStand(t)
	s.recovery = security.HashPassword(recoveryCode)
	if to, page := s.login("recovery_code", "A1B2C3-D4E5F6-000000"); to != "/login" || !strings.Contains(page, "Неверный резервный код") {
		t.Errorf("wrong recovery code: to %s", to)
	}
	if to, _ := s.login("recovery_code", " "+strings.ToLower(recoveryCode)); to != "/profile/2fa" {
		t.Fatalf("recovery code leads to %s", to)
	}
	if html := s.get("/profile/2fa"); !strings.Contains(html, "по резервному коду") || !strings.Contains(html, "осталось: 1 из 8") {
		t.Error("the user is not told what to do next")
	}
	if !s.db.saw("UPDATE user_recovery_codes SET used_at=NOW()") || !s.db.saw(appdb.RecoveryLoginReason) {
		t.Error("the code is not spent or the login is not logged")
	}
	s.db.affected = func(q string) int64 {
		if strings.Contains(q, "user_recovery_codes") {
			return 0 // код успели использовать
		}
		return 1
	}
	if to, _ := s.login("recovery_code", recoveryCode); to != "/login" {
		t.Error("a spent recovery code works")
	}
}

func TestEnable2FA(t *testing.T) {
	s := newLoginStand(t)
	secret := s.secret
	setup := func(row []driver.Value) { row[11], row[12], row[13] = false, "", secret }
	s.changeUser(setup)
	s.secret = "" // сессия открыта ещё без 2FA
	s.get("/test-login")
	other := s.client.Jar
	s.newBrowser()
	s.get("/test-login")
	s.secret = secret

	if to, _ := s.post("/profile/2fa/confirm", url.Values{"totp_code": {"000000"}}); to != "/profile/2fa" || s.db.saw(enable2FA) {
		t.Fatalf("a wrong code enables 2FA: to %s", to)
	}
	_, html := s.post("/profile/2fa/confirm", url.Values{"totp_code": {s.code()}})
	codes := regexp.MustCompile(`<code>([0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6})</code>`).FindAllStringSubmatch(html, -1)
	if len(codes) != recoveryCodeCount || !s.db.saw(enable2FA+", totp_secret=$1, totp_pending_secret='' WHERE id=$2 |"+secret) {
		t.Fatalf("2FA is not enabled, %d recovery codes", len(codes))
	}
	if s.db.saw(codes[0][1]) {
		t.Error("recovery codes are stored as they are")
	}
	s.changeUser(nil)
	if html := s.get("/profile/2fa"); !strings.Contains(html, "Защита включена") {
		t.Error("the user is logged out after enabling 2FA")
	}
	s.client.Jar = other
	if html := s.get("/profile/2fa"); strings.Contains(html, "Защита включена") {
		t.Error("another browser stays logged in without the code")
	}
}

func TestSettingUp2FACanBeRestarted(t *testing.T) {
	s := newLoginStand(t)
	s.changeUser(func(row []driver.Value) { row[11], row[13] = false, "KRSXG5CTMVRXEZLU" })
	if html := s.get("/profile/2fa"); !strings.Contains(html, "KRSXG5CTMVRXEZLU") || !strings.Contains(html, `action="/profile/2fa/start"`) {
		t.Error("no manual key or no way to start again")
	}
	if to, _ := s.post("/profile/2fa/start", url.Values{}); to != "/profile/2fa" || !s.db.saw("SET totp_pending_secret=$1") {
		t.Error("a new key is not created")
	}
	s.changeUser(nil)
	if resp, err := s.client.Get(s.server.URL + "/profile/2fa/qr"); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Error("the QR code is available after the setup")
	}
}

func TestChanging2FANeedsPasswordAndCode(t *testing.T) {
	s := newLoginStand(t)
	s.recovery = security.HashPassword(recoveryCode)
	try := func(action, password, code string) (to, html string) {
		s.db.forget()
		return s.post("/profile/2fa/"+action, url.Values{"current_password": {password}, "code": {code}})
	}
	for _, action := range []string{"disable", "recovery"} {
		for name, form := range map[string][2]string{
			"wrong password": {"nope", s.code()}, "no code": {ownPassword, ""}, "wrong code": {ownPassword, "000000"},
			"wrong recovery code": {ownPassword, "A1B2C3-D4E5F6-000000"},
		} {
			if to, _ := try(action, form[0], form[1]); to != "/profile/2fa" || s.db.saw(disable2FA) || s.db.saw("DELETE FROM user_recovery_codes") {
				t.Errorf("%s with %s", action, name)
			}
			codeTries.Clear("1")
		}
	}
	_, html := try("recovery", ownPassword, s.code())
	if strings.Count(html, "<code>") != recoveryCodeCount || !s.db.saw("INSERT INTO user_recovery_codes") || !s.db.saw("2FA new recovery codes") {
		t.Error("no new recovery codes")
	}
	if to, _ := try("disable", ownPassword, recoveryCode); to != "/profile/2fa" || !s.db.saw(disable2FA) || !s.db.saw("2FA disabled") {
		t.Error("2FA cannot be turned off without the phone")
	}
	s.changeUser(func(row []driver.Value) { row[11], row[12] = false, "" })
	if html := s.get("/profile/2fa"); !strings.Contains(html, "2FA отключена") {
		t.Error("the user is logged out after turning 2FA off")
	}
	for i := 0; i < security.LimitCount; i++ {
		s.changeUser(nil)
		s.get("/test-login")
		try("disable", "nope", "000000")
	}
	s.forgetCodes()
	if try("disable", ownPassword, s.code()); s.db.saw(disable2FA) {
		t.Error("the password can be guessed without a limit")
	}
}

func TestRequired2FA(t *testing.T) {
	s := newStand(t)
	for _, tt := range []struct {
		role, require string
		enabled, want bool
	}{
		{"admin", "", false, false}, {"admin", "admin", false, true}, {"admin", "admin", true, false}, {"manager", "admin", false, false},
		{"manager", "manager", false, true}, {"admin", "manager", false, true}, {"viewer", "manager", false, false}, {"viewer", "viewer", false, true},
	} {
		s.db.row = func(q string) []driver.Value {
			row := pageRow(q)
			row[3], row[11], row[15] = tt.role, tt.enabled, tt.require
			return row
		}
		if u, err := appdb.GetUserByID(s.h.db, 1); err != nil || u.MustEnable2FA != tt.want {
			t.Errorf("%+v: got %+v, %v", tt, u, err)
		}
	}

	s.db.row = pageRow
	send := func(role string) string {
		w, _ := s.submit(s.h.UsersPost, "/admin/users", url.Values{"action": {"require_2fa"}, "role": {role}})
		return s.flash(w)
	}
	if text := send("root"); !strings.Contains(text, "Неизвестная роль") || s.db.saw("security_settings (id") {
		t.Errorf("unknown role is saved: %q", text)
	}
	if text := send("manager"); !strings.HasPrefix(text, "ok: ") || !s.db.saw("ON CONFLICT (id) DO UPDATE SET require_2fa=$1 |manager") || !s.db.saw("2fa.require role=manager") {
		t.Errorf("not saved or not logged: %q", text)
	}
	if html := s.page(s.h.Users, "/admin/users"); !strings.Contains(html, `value="manager" selected`) {
		t.Error("the current choice is not shown")
	}
}

func TestAdminResets2FA(t *testing.T) {
	s := newStand(t)
	enabled := true
	s.db.row = func(q string) []driver.Value {
		row := pageRow(q)
		if strings.Contains(q, "FROM users WHERE id=$1") {
			row[11] = enabled
		}
		return row
	}
	reset := func(uid string) string {
		w, _ := s.submit(s.h.UsersPost, "/admin/users", url.Values{"action": {"reset_2fa"}, "uid": {uid}})
		return s.flash(w)
	}
	if text := reset("1"); s.db.saw(disable2FA) || !strings.Contains(text, "в профиле") {
		t.Errorf("own 2FA is reset without a code: %q", text)
	}
	if text := reset("2"); !strings.HasPrefix(text, "ok: ") || !s.db.saw(disable2FA) || !s.db.saw("user.reset_2fa") || !s.db.saw("DELETE FROM user_recovery_codes") {
		t.Errorf("not reset: %q", text)
	}
	enabled = false
	if text := reset("2"); s.db.saw(disable2FA) || !strings.Contains(text, "не включена") {
		t.Errorf("nothing to reset: %q", text)
	}
}

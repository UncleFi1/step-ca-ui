package handlers

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql/driver"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	chiMiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/websocket"
	appdb "step-ui/db"
	mw "step-ui/middleware"
	"step-ui/models"
	"step-ui/security"
)

// ─── SSH-сервер вместо настоящего: повторяет ввод, на "exit" заканчивает сеанс ─

type sshServer struct {
	addr    string
	hostKey ssh.PublicKey

	mu      sync.Mutex
	logins  int
	command string
	sizes   []string
}

func (s *sshServer) seen() (logins int, command, sizes string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins, s.command, strings.Join(s.sizes, " ")
}

func newKey(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "test")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer, pem.EncodeToMemory(block)
}

func startSSH(t *testing.T, allowed ssh.PublicKey) *sshServer {
	t.Helper()
	host, _ := newKey(t)
	s := &sshServer{hostKey: host.PublicKey()}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() != "root" || string(key.Marshal()) != string(allowed.Marshal()) {
			return nil, fmt.Errorf("unknown key")
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s.addr = l.Addr().String()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(conn, cfg)
		}
	}()
	return s
}

func (s *sshServer) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	defer conn.Close()
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.logins++
	s.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for ch := range chans {
		c, requests, err := ch.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range requests {
				s.mu.Lock()
				switch r.Type {
				case "pty-req":
					var p struct {
						Term                      string
						Cols, Rows, Width, Height uint32
						Modes                     string
					}
					ssh.Unmarshal(r.Payload, &p)
					s.sizes = append(s.sizes, fmt.Sprintf("%dx%d", p.Cols, p.Rows))
				case "window-change":
					var p struct{ Cols, Rows, Width, Height uint32 }
					ssh.Unmarshal(r.Payload, &p)
					s.sizes = append(s.sizes, fmt.Sprintf("%dx%d", p.Cols, p.Rows))
				case "exec":
					var p struct{ Command string }
					ssh.Unmarshal(r.Payload, &p)
					s.command = p.Command
					go shell(c, p.Command)
				}
				s.mu.Unlock()
				if r.WantReply {
					r.Reply(true, nil)
				}
			}
		}()
	}
}

func shell(c ssh.Channel, command string) {
	defer c.Close()
	if command != "tmux -V" {
		io.WriteString(c, "welcome\r\n")
		buf := make([]byte, 1024)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			fmt.Fprintf(c, "echo:%s\r\n", buf[:n])
			if string(buf[:n]) == "exit\r" {
				break
			}
		}
	}
	c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
}

// ─── Стенд: интерфейс с настоящими middleware, вошедший admin и включённый терминал ─

// accountCreated — когда создан admin на стенде. adminRecord — его запись в config.
var accountCreated = time.Unix(1700000001, 500_000_000)

const adminRecord = "1:@1700000001"

type terminalStand struct {
	*stand
	t      *testing.T
	ssh    *sshServer
	server *httptest.Server
	client *http.Client
	secret string
	config map[string]string

	recovery string // хэш неиспользованного резервного кода

	mu   sync.Mutex
	user func(row []driver.Value) // правка пользователя в базе
}

func newTerminalStand(t *testing.T) *terminalStand {
	s := &terminalStand{stand: newStand(t), t: t, secret: "JBSWY3DPEHPK3PXP"}
	hash := security.HashPassword(ownPassword)
	s.db.row = func(q string) []driver.Value {
		row := pageRow(q)
		if strings.Contains(q, "FROM users WHERE username=$1") {
			return []driver.Value{int64(1), "admin", hash, "admin", true, time.Now(), nil, nil, true, s.secret, ""}
		}
		if strings.Contains(q, "FROM user_recovery_codes") && s.recovery != "" {
			return []driver.Value{int64(5), s.recovery}
		}
		if strings.Contains(q, "FROM users WHERE id=$1") {
			row[2], row[5], row[11], row[12] = hash, accountCreated, true, s.secret
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.user != nil {
				s.user(row)
			}
		}
		return row
	}

	signer, private := newKey(t)
	s.ssh = startSSH(t, signer.PublicKey())
	realDir, realRecheck, realTries := terminalDir, terminalRecheck, codeTries
	terminalDir, terminalRecheck = t.TempDir(), 20*time.Millisecond
	codeTries = security.NewRateLimiter(security.LimitCount, security.LimitWindow, security.BlockTime)
	t.Cleanup(func() { terminalDir, terminalRecheck, codeTries = realDir, realRecheck, realTries })
	if err := os.WriteFile(filepath.Join(terminalDir, "id_ed25519"), private, 0o600); err != nil {
		t.Fatal(err)
	}
	s.config = map[string]string{
		"address": s.ssh.addr, "user": "root", "host": "ca-server", "ui_users": "7:@5," + adminRecord, "project": "/root/it's here",
		"host_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.ssh.hostKey))),
	}
	s.writeConfig()

	r := chi.NewRouter()
	r.Use(chiMiddleware.Recoverer, chiMiddleware.RequestSize(10<<20), mw.ClientIP(nil), mw.SecurityHeaders(false))
	r.Get("/test-login", func(w http.ResponseWriter, r *http.Request) {
		s.h.completeLogin(w, r, &models.User{ID: 1, Username: "admin", Role: "admin", PasswordHash: hash, TOTPSecret: s.secret}, "")
		sess := s.h.sess(r)
		sess.Values["csrf_token"] = "tok"
		sess.Save(r, w)
	})
	r.Get("/test-csrf", func(w http.ResponseWriter, r *http.Request) {
		sess := s.h.sess(r)
		sess.Values["csrf_token"] = "tok"
		sess.Save(r, w)
	})
	r.Get("/login", s.h.LoginGet)
	r.Post("/login", s.h.LoginPost)
	r.Group(func(r chi.Router) {
		r.Use(mw.RequireLogin(s.h.store, func(id int) (*models.User, error) { return appdb.GetUserByID(s.h.db, id) }))
		r.Use(mw.RequireRole("admin", s.h.store))
		r.Get("/logout", s.h.Logout)
		r.Get("/profile/2fa", s.h.Profile2FAGet)
		r.Post("/profile/2fa/start", s.h.Profile2FAStart)
		r.Get("/profile/2fa/qr", s.h.Profile2FAQR)
		r.Post("/profile/2fa/confirm", s.h.Profile2FAConfirm)
		r.Post("/profile/2fa/recovery", s.h.Profile2FARecovery)
		r.Post("/profile/2fa/disable", s.h.Profile2FADisable)
		r.Get("/admin/console", s.h.AdminConsoleGet)
		r.Post("/admin/console/open", s.h.AdminConsoleOpen)
		r.Get("/admin/console/ws", s.h.AdminConsoleWS)
	})
	s.server = httptest.NewServer(r)
	t.Cleanup(s.server.Close)
	jar, _ := cookiejar.New(nil)
	s.client = &http.Client{Jar: jar}
	s.get("/test-login")
	return s
}

func (s *terminalStand) writeConfig() {
	text := ""
	for k, v := range s.config {
		text += k + "=" + v + "\n"
	}
	if err := os.WriteFile(filepath.Join(terminalDir, "config"), []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *terminalStand) changeUser(f func(row []driver.Value)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.user = f
}

func (s *terminalStand) get(path string) string {
	s.t.Helper()
	resp, err := s.client.Get(s.server.URL + path)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body)
}

func (s *terminalStand) code() string {
	code, err := totp.GenerateCode(s.secret, time.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return code
}

// forgetCodes позволяет не ждать следующего кода.
func (s *terminalStand) forgetCodes() {
	s.h.codes.mu.Lock()
	defer s.h.codes.mu.Unlock()
	clear(s.h.codes.last)
}

func (s *terminalStand) open(code, csrf string) (ticket, problem string) {
	s.t.Helper()
	return s.openWith(ownPassword, code, csrf)
}

func (s *terminalStand) openWith(password, code, csrf string) (ticket, problem string) {
	s.t.Helper()
	resp, err := s.client.PostForm(s.server.URL+"/admin/console/open", url.Values{"csrf_token": {csrf}, "current_password": {password}, "totp_code": {code}})
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	var reply struct{ Ticket, Error string }
	if err := json.NewDecoder(resp.Body).Decode(&reply); err != nil {
		s.t.Fatalf("status %d: %v", resp.StatusCode, err)
	}
	return reply.Ticket, reply.Error
}

func (s *terminalStand) dial(origin string) (*websocket.Conn, error) {
	cfg, err := websocket.NewConfig(strings.Replace(s.server.URL, "http", "ws", 1)+"/admin/console/ws", origin)
	if err != nil {
		s.t.Fatal(err)
	}
	u, _ := url.Parse(s.server.URL)
	for _, c := range s.client.Jar.Cookies(u) {
		cfg.Header.Add("Cookie", c.String())
	}
	ws, err := websocket.DialConfig(cfg)
	if err == nil {
		ws.SetDeadline(time.Now().Add(10 * time.Second))
		s.t.Cleanup(func() { ws.Close() })
	}
	return ws, err
}

func (s *terminalStand) connect(ticket string) *websocket.Conn {
	s.t.Helper()
	ws, err := s.dial(s.server.URL)
	if err != nil {
		s.t.Fatal(err)
	}
	send(s.t, ws, terminalMessage{Ticket: ticket, Cols: 120, Rows: 40})
	return ws
}

// terminal открывает терминал и дожидается приветствия сервера.
func (s *terminalStand) terminal() *websocket.Conn {
	s.t.Helper()
	s.forgetCodes()
	ticket, problem := s.open(s.code(), "tok")
	if ticket == "" {
		s.t.Fatalf("no ticket: %s", problem)
	}
	ws := s.connect(ticket)
	if out, closed := read(ws, "welcome"); !strings.Contains(out, "welcome") {
		s.t.Fatalf("no shell: %q, closed: %q", out, closed)
	}
	return ws
}

func send(t *testing.T, ws *websocket.Conn, m terminalMessage) {
	t.Helper()
	if err := websocket.JSON.Send(ws, m); err != nil {
		t.Fatal(err)
	}
}

// read собирает вывод, пока не встретит want или терминал не закроется с причиной.
func read(ws *websocket.Conn, want string) (out, closed string) {
	for {
		var frame []byte
		if err := websocket.Message.Receive(ws, &frame); err != nil {
			return out, closed
		}
		var end map[string]string
		if ws.PayloadType == websocket.TextFrame && json.Unmarshal(frame, &end) == nil {
			return out, end["closed"]
		}
		out += string(frame)
		if want != "" && strings.Contains(out, want) {
			return out, ""
		}
	}
}

func (s *terminalStand) waitFor(fragment string) {
	s.t.Helper()
	for i := 0; i < 200; i++ {
		if s.db.saw(fragment) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.t.Errorf("the log has no %q", fragment)
}

// ─── Тесты ────────────────────────────────────────────────────────────────────

func TestTerminal(t *testing.T) {
	s := newTerminalStand(t)
	if err := CheckTerminal(); err != nil {
		t.Fatalf("check-terminal: %v", err)
	}
	code := s.code()
	ticket, problem := s.open(code, "tok")
	if ticket == "" {
		t.Fatal(problem)
	}
	ws := s.connect(ticket)
	read(ws, "welcome")
	send(t, ws, terminalMessage{Input: "пароль-в-команде"})
	if out, _ := read(ws, "echo:"); !strings.Contains(out, "echo:пароль-в-команде") {
		t.Fatalf("input is lost: %q", out)
	}
	send(t, ws, terminalMessage{Cols: 200, Rows: 50})
	send(t, ws, terminalMessage{}) // «я ещё здесь» ничего не вводит
	send(t, ws, terminalMessage{Input: "exit\r"})
	if out, closed := read(ws, ""); closed != "Сеанс завершён." || strings.Count(out, "echo:") != 1 {
		t.Errorf("out %q, closed %q", out, closed)
	}
	_, command, sizes := s.ssh.seen()
	if sizes != "120x40 200x50" {
		t.Errorf("window sizes %q", sizes)
	}
	if !strings.Contains(command, "tmux") || !strings.Contains(command, "web-1") {
		t.Errorf("the shell does not survive a restart: %s", command)
	}
	s.waitFor("terminal.open root@ca-server")
	s.waitFor("terminal.close")
	if s.db.saw("пароль-в-команде") || s.db.saw(ticket) {
		t.Error("typed text or the ticket is in the log")
	}

	// Пропуск одноразовый, код 2FA тоже.
	if _, closed := read(s.connect(ticket), ""); !strings.Contains(closed, "Пропуск устарел") {
		t.Errorf("used ticket: %q", closed)
	}
	if again, problem := s.open(code, "tok"); again != "" || !strings.Contains(problem, "уже использован") {
		t.Errorf("used code: ticket=%v problem=%q", again != "", problem)
	}
	if logins, _, _ := s.ssh.seen(); logins != 2 {
		t.Errorf("%d logins to the server, want 2: check-terminal and the terminal", logins)
	}
}

func TestTerminalRefusals(t *testing.T) {
	s := newTerminalStand(t)
	refused := func(name, code, csrf, want string) {
		t.Helper()
		if ticket, problem := s.open(code, csrf); ticket != "" || !strings.Contains(problem, want) {
			t.Errorf("%s: ticket=%v problem=%q", name, ticket != "", problem)
		}
	}
	refused("no csrf", s.code(), "", "обновите")
	refused("wrong code", "000000", "tok", "Неверный код")
	refused("empty code", "", "tok", "Неверный код")
	// Код можно посчитать по секрету из бэкапа, поэтому без пароля он не подходит.
	for _, password := range []string{"", "nope"} {
		if ticket, problem := s.openWith(password, s.code(), "tok"); ticket != "" || problem != "Неверный текущий пароль." {
			t.Errorf("password %q: ticket=%v problem=%q", password, ticket != "", problem)
		}
	}
	if s.db.saw("nope") {
		t.Error("the password is in the log")
	}
	codeTries.Clear("1")

	s.changeUser(func(row []driver.Value) { row[11] = false })
	refused("2FA is off", s.code(), "tok", "не разрешён")
	s.changeUser(func(row []driver.Value) { row[0] = int64(2) })
	refused("another administrator", s.code(), "tok", "не разрешён")
	s.changeUser(nil)
	s.changeUser(func(row []driver.Value) { row[17] = true })
	refused("password or 2FA was reset by someone else", s.code(), "tok", "подтвердить на сервере")
	s.changeUser(func(row []driver.Value) { row[5] = accountCreated.Add(time.Second) })
	refused("another account got the number", s.code(), "tok", "не разрешён")
	s.changeUser(func(row []driver.Value) { row[5] = nil })
	refused("an account without a date", s.code(), "tok", "не разрешён")
	s.changeUser(nil)
	s.config["ui_users"] = "1"
	s.writeConfig()
	refused("a record without a mark", s.code(), "tok", "подтвердить на сервере")

	// Запись версии 1.9.0: доступ только с той 2FA, с которой терминал включили.
	s.config["ui_users"] = "1:" + totpMark("KRSXG5CTMVRXEZLU")
	s.writeConfig()
	refused("2FA was set up again", s.code(), "tok", "подтвердить на сервере")
	s.config["ui_users"] = "1:" + totpMark(s.secret)
	s.writeConfig()
	if ticket, problem := s.open(s.code(), "tok"); ticket == "" {
		t.Errorf("a record of 1.9.0 stopped working: %s", problem)
	}
	s.forgetCodes()

	os.Remove(filepath.Join(terminalDir, "config"))
	refused("switched off", s.code(), "tok", "выключен")
	s.writeConfig()

	if _, err := s.dial("https://evil.example"); err == nil {
		t.Error("a foreign site opens the terminal")
	}
	if _, closed := read(s.connect("guess"), ""); !strings.Contains(closed, "Пропуск устарел") {
		t.Errorf("made up ticket: %q", closed)
	}

	for i := 0; i < security.LimitCount; i++ {
		s.open("000000", "tok")
	}
	refused("code guessing", s.code(), "tok", "подождите")
	if logins, _, _ := s.ssh.seen(); logins != 0 {
		t.Errorf("%d logins to the server", logins)
	}
	s.waitFor("terminal.denied")
}

// Открытая до обновления страница 1.9.0 присылает только код.
func TestOldConsolePageDoesNotBlockTheUser(t *testing.T) {
	s := newTerminalStand(t)
	for i := 0; i <= security.LimitCount; i++ {
		resp, err := s.client.PostForm(s.server.URL+"/admin/console/open", url.Values{"csrf_token": {"tok"}, "totp_code": {s.code()}})
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "обновите её") {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
	}
	if ticket, problem := s.open(s.code(), "tok"); ticket == "" {
		t.Errorf("the reloaded page does not work: %s", problem)
	}
}

func TestTerminalTicketBelongsToItsUser(t *testing.T) {
	var all terminals
	ticket := all.issue(&models.User{ID: 1})
	if _, ok := all.redeem(ticket, 2); ok {
		t.Error("another user got in")
	}
	if _, ok := all.redeem(ticket, 1); ok {
		t.Error("the ticket is alive after a wrong attempt")
	}
	all.tickets["old"] = terminalTicket{user: models.User{ID: 1}, expires: time.Now().Add(-time.Second)}
	if _, ok := all.redeem("old", 1); ok {
		t.Error("the ticket never expires")
	}
}

func TestTerminalTimeLimits(t *testing.T) {
	s := newTerminalStand(t)
	idle, maxTime := terminalIdle, terminalMaxTime
	t.Cleanup(func() { terminalIdle, terminalMaxTime = idle, maxTime })
	terminalIdle = 0
	if _, closed := read(s.terminal(), ""); !strings.Contains(closed, "ничего не вводили") {
		t.Errorf("idle terminal: %q", closed)
	}
	terminalIdle, terminalMaxTime = idle, 0
	if _, closed := read(s.terminal(), ""); !strings.Contains(closed, "дольше 8 часов") {
		t.Errorf("long terminal: %q", closed)
	}
}

func TestTerminalChecksServerKey(t *testing.T) {
	s := newTerminalStand(t)
	other, _ := newKey(t)
	s.config["host_key"] = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other.PublicKey())))
	s.writeConfig()
	if CheckTerminal() == nil {
		t.Error("check-terminal trusts another server")
	}
	ticket, _ := s.open(s.code(), "tok")
	if _, closed := read(s.connect(ticket), ""); !strings.Contains(closed, "Соединение отклонено") {
		t.Errorf("closed: %q", closed)
	}
	if logins, _, _ := s.ssh.seen(); logins != 0 {
		t.Error("the key was offered to another server")
	}
}

func TestTerminalClosesWhenAccessIsRevoked(t *testing.T) {
	s := newTerminalStand(t)
	for name, revoke := range map[string]func(){
		"blocked":          func() { s.changeUser(func(row []driver.Value) { row[4] = false }) },
		"not an admin":     func() { s.changeUser(func(row []driver.Value) { row[3] = "viewer" }) },
		"2FA is off":       func() { s.changeUser(func(row []driver.Value) { row[11] = false }) },
		"another 2FA":      func() { s.changeUser(func(row []driver.Value) { row[12] = "KRSXG5CTMVRXEZLU" }) },
		"reset by others":  func() { s.changeUser(func(row []driver.Value) { row[17] = true }) },
		"password changed": func() { s.changeUser(func(row []driver.Value) { row[2] = "$2a$10$other" }) },
		"restored base":    func() { s.changeUser(func(row []driver.Value) { row[5] = time.Now() }) },
		"switched off":     func() { os.Remove(filepath.Join(terminalDir, "config")) },
	} {
		ws := s.terminal()
		revoke()
		if _, closed := read(ws, ""); closed != "Доступ к терминалу закрыт." {
			t.Errorf("%s: closed %q", name, closed)
		}
		s.changeUser(nil)
		s.writeConfig()
	}

	// Второй терминал вытесняет первый, выход из интерфейса закрывает и его.
	first := s.terminal()
	second := s.terminal()
	if _, closed := read(first, ""); !strings.Contains(closed, "в другом окне") {
		t.Errorf("first terminal: %q", closed)
	}
	s.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.get("/logout")
	if _, closed := read(second, ""); !strings.Contains(closed, "вышли") {
		t.Errorf("after logout: %q", closed)
	}
}

func TestConsolePageStates(t *testing.T) {
	s := newTerminalStand(t)
	const form = `id="terminalForm"`
	if html := s.get("/admin/console"); !strings.Contains(html, form) || !strings.Contains(html, "root@ca-server") ||
		!strings.Contains(html, `bash &#39;/root/it&#39;\&#39;&#39;s here/auto-update.sh&#39; --now`) {
		t.Error("the terminal is ready, but the page does not offer it")
	}
	// Без JavaScript браузер отправил бы форму сам и методом GET записал бы пароль в адрес.
	if html := s.get("/admin/console"); !strings.Contains(html, `method="POST" action="/admin/console/open"`) {
		t.Error("without JavaScript the password gets into the address")
	}
	expect := func(name, want string) {
		t.Helper()
		html := s.get("/admin/console")
		if strings.Contains(html, form) || !strings.Contains(html, want) || !strings.Contains(html, "</html>") {
			t.Errorf("%s: no %q", name, want)
		}
		if strings.Contains(html, "PRIVATE KEY") || strings.Contains(html, s.ssh.addr) {
			t.Errorf("%s: the page shows the key or the address", name)
		}
	}
	const promise, command = "откроется, как только вы настроите 2FA", "web-terminal.sh --enable<"
	s.changeUser(func(row []driver.Value) { row[11] = false })
	expect("2FA is off", "Включить 2FA")
	expect("2FA is off", promise)
	s.changeUser(func(row []driver.Value) { row[11], row[17] = false, true })
	expect("2FA is off and the password was reset", "Включить 2FA")
	expect("2FA is off and the password was reset", command)
	if strings.Contains(s.get("/admin/console"), promise) {
		t.Error("2FA alone will not open the terminal, but the page says it will")
	}
	s.changeUser(func(row []driver.Value) { row[0] = int64(2) })
	expect("another administrator", "--enable --login admin<")
	s.changeUser(func(row []driver.Value) { row[0], row[1] = int64(2), "it's; reboot" })
	expect("a login that is a command", "--login &#39;it&#39;\\&#39;&#39;s; reboot&#39;<")
	s.changeUser(nil)
	s.config["ui_users"] = "1:" + totpMark("KRSXG5CTMVRXEZLU")
	s.writeConfig()
	expect("2FA was set up again", "нужно подтвердить на сервере")
	s.changeUser(func(row []driver.Value) { row[11] = false })
	expect("2FA of 1.9.0 is off", command)
	s.config["ui_users"] = adminRecord
	s.writeConfig()
	s.changeUser(func(row []driver.Value) { row[17] = true })
	expect("reset by someone else", "нужно подтвердить на сервере")
	s.changeUser(nil)
	os.WriteFile(filepath.Join(terminalDir, "id_ed25519"), []byte("garbage"), 0o600)
	expect("damaged key", "не до конца")
	os.Remove(filepath.Join(terminalDir, "config"))
	expect("switched off", "Терминал выключен")
}

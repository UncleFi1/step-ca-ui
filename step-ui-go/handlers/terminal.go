package handlers

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/websocket"
	appdb "step-ui/db"
	"step-ui/models"
	"step-ui/security"
)

// Терминал сервера: браузер → WebSocket → step-ui → SSH на сам сервер.
//
// Разрешает его только владелец сервера скриптом web-terminal.sh: он создаёт ключ и
// записывает, куда подключаться, какой ключ у сервера и кому из администраторов можно.
// Из браузера этого не изменить. Названному администратору терминал открывается, как
// только он настроит 2FA. Украденной сессии для этого мало: и настройка 2FA, и каждый вход
// требуют пароль, а если пароль или 2FA сбросил кто-то другой, терминал ждёт подтверждения
// на сервере (TerminalHold). Одного кода не хватило бы: секреты 2FA лежат в бэкапе, а его
// администратор скачивает из браузера.

// terminalDir — папка web-terminal из проекта, подключена только на чтение.
var terminalDir = "/opt/step-ui/web-terminal"

var (
	terminalRecheck = 15 * time.Second // как часто проверять, что терминал ещё разрешён
	terminalIdle    = 30 * time.Minute
	terminalMaxTime = 8 * time.Hour
)

const (
	terminalTicketTTL = 30 * time.Second
	terminalSilence   = 90 * time.Second // браузер даёт о себе знать каждые 30 секунд
	terminalFrame     = 64 << 10
)

// ─── Куда подключаться ────────────────────────────────────────────────────────

type terminalTarget struct {
	Host    string // имя сервера для страницы
	User    string
	Project string // папка проекта на сервере
	addr    string
	users   map[int]string // кому можно → отметка из config, см. accountMark
	hostKey ssh.PublicKey
	key     ssh.Signer
}

// loadTerminalTarget возвращает os.ErrNotExist, если терминал выключен.
func loadTerminalTarget() (*terminalTarget, error) {
	fields, err := readKeyValues(filepath.Join(terminalDir, "config"))
	if err != nil {
		return nil, err
	}
	t := &terminalTarget{Host: fields["host"], User: fields["user"], Project: fields["project"], addr: fields["address"], users: map[int]string{}}
	for _, item := range strings.Split(fields["ui_users"], ",") {
		id, mark, _ := strings.Cut(item, ":")
		if n, err := strconv.Atoi(id); err == nil {
			t.users[n] = mark
		}
	}
	if t.addr == "" || t.User == "" || len(t.users) == 0 {
		return nil, errors.New("terminal config is incomplete")
	}
	if t.hostKey, _, _, _, err = ssh.ParseAuthorizedKey([]byte(fields["host_key"])); err != nil {
		return nil, fmt.Errorf("terminal host_key: %w", err)
	}
	raw, err := os.ReadFile(filepath.Join(terminalDir, "id_ed25519"))
	if err != nil {
		return nil, fmt.Errorf("terminal key: %v", err)
	}
	if t.key, err = ssh.ParsePrivateKey(raw); err != nil {
		return nil, fmt.Errorf("terminal key: %w", err)
	}
	return t, nil
}

// accountMark — отметка, что номер в config относится именно к этой учётной записи. Одного
// номера мало: после переустановки или восстановления старой базы он достанется другому.
func accountMark(user *models.User) string {
	var created int64
	if user.CreatedAt != nil {
		created = user.CreatedAt.Unix()
	}
	return "@" + strconv.FormatInt(created, 10)
}

// totpMark — отпечаток секрета 2FA. Его записывала версия 1.9.0: доступ был только с той 2FA,
// с которой терминал включили. Такая запись действует, пока на сервере не повторят --enable.
func totpMark(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:8])
}

// unconfirmed — после смены пароля или 2FA администратора нужно подтвердить на сервере.
func (t *terminalTarget) unconfirmed(user *models.User) bool {
	mark := t.users[user.ID]
	return user.TerminalHold || !strings.HasPrefix(mark, "@") && mark != totpMark(user.TOTPSecret)
}

func (t *terminalTarget) dial() (*ssh.Client, error) {
	conn, err := net.DialTimeout("tcp", t.addr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	algorithms := []string{t.hostKey.Type()}
	if t.hostKey.Type() == ssh.KeyAlgoRSA {
		algorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, t.addr, &ssh.ClientConfig{
		User:              t.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(t.key)},
		HostKeyCallback:   ssh.FixedHostKey(t.hostKey),
		HostKeyAlgorithms: algorithms,
	})
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

func terminalDialError(err error) string {
	switch text := err.Error(); {
	case strings.Contains(text, "host key mismatch"), strings.Contains(text, "no common algorithm for host key"):
		return "Ключ SSH на сервере не тот, что записан при включении терминала. Соединение отклонено."
	case strings.Contains(text, "unable to authenticate"):
		return "Сервер не принял ключ терминала."
	}
	return "Не удалось подключиться к SSH на сервере."
}

// CheckTerminal проверяет вход на сервер. Её вызывает web-terminal.sh: step-ui check-terminal.
func CheckTerminal() error {
	target, err := loadTerminalTarget()
	if err != nil {
		return err
	}
	client, err := target.dial()
	if err != nil {
		return err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	if out, err := session.CombinedOutput("tmux -V"); err != nil {
		return fmt.Errorf("tmux: %s %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

// terminalCommand открывает оболочку внутри tmux. Без него перезапуск step-ui обрывал бы
// и терминал, и запущенную в нём команду: например, docker compose успел бы остановить
// step-ui, но не поднял бы его снова. С tmux команда доработает, а следующий вход вернёт
// в то же окно. Сокет отдельный, чтобы не задеть tmux самого владельца.
func terminalCommand(userID int) string {
	name := "web-" + strconv.Itoa(userID)
	return `exec sh -c 'tmux -L step-ui has-session -t "=` + name + `" 2>/dev/null || ` +
		`tmux -u -L step-ui -f /dev/null start-server \; set -g status off \; set -g history-limit 20000 \; ` +
		`set -g escape-time 20 \; set -g default-terminal screen-256color \; ` +
		`set -g terminal-overrides "xterm*:smcup@:rmcup@" \; new-session -d -s "` + name + `" -c "$HOME"; ` +
		`exec tmux -u -L step-ui attach -d -t "=` + name + `"'`
}

// ─── Пропуска и открытые терминалы ────────────────────────────────────────────

type terminalTicket struct {
	user    models.User
	expires time.Time
}

type terminals struct {
	mu      sync.Mutex
	tickets map[string]terminalTicket
	open    map[int]*terminalLink // у пользователя один терминал
}

type terminalLink struct{ closed chan string }

func (l *terminalLink) close(reason string) {
	select {
	case l.closed <- reason:
	default: // уже закрывается
	}
}

// issue выдаёт одноразовый пропуск для WebSocket. Прежний пропуск пользователя гаснет.
func (t *terminals) issue(user *models.User) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tickets == nil {
		t.tickets = map[string]terminalTicket{}
	}
	for k, v := range t.tickets {
		if v.user.ID == user.ID || time.Now().After(v.expires) {
			delete(t.tickets, k)
		}
	}
	ticket := security.GenerateToken()
	t.tickets[ticket] = terminalTicket{user: *user, expires: time.Now().Add(terminalTicketTTL)}
	return ticket
}
func (t *terminals) redeem(ticket string, userID int) (*models.User, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.tickets[ticket]
	delete(t.tickets, ticket)
	if !ok || v.user.ID != userID || time.Now().After(v.expires) {
		return nil, false
	}
	return &v.user, true
}

func (t *terminals) add(userID int) *terminalLink {
	link := &terminalLink{closed: make(chan string, 1)}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.open == nil {
		t.open = map[int]*terminalLink{}
	}
	if old := t.open[userID]; old != nil {
		old.close("Терминал открыт в другом окне.")
	}
	t.open[userID] = link
	return link
}

func (t *terminals) remove(userID int, link *terminalLink) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.open[userID] == link {
		delete(t.open, userID)
	}
}

func (t *terminals) closeFor(userID int, reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if link := t.open[userID]; link != nil {
		link.close(reason)
	}
}

// ─── HTTP ─────────────────────────────────────────────────────────────────────

// terminalProblem объясняет, почему пользователю нельзя открыть терминал. Пусто — можно.
func terminalProblem(user *models.User, target *terminalTarget) string {
	if user == nil || !user.IsActive || user.Role != "admin" {
		return "denied"
	}
	mark, allowed := target.users[user.ID]
	switch {
	case !allowed, strings.HasPrefix(mark, "@") && mark != accountMark(user):
		return "denied"
	case !user.TOTPEnabled:
		return "no2fa"
	case target.unconfirmed(user):
		return "confirm"
	}
	return ""
}

func (h *Handler) auditTerminal(r *http.Request, user *models.User, ok bool, text string) {
	if err := appdb.LogAuth(h.db, user.Username, r.RemoteAddr, ok, adminAuditPrefix+"terminal."+text); err != nil {
		log.Printf("terminal: audit: %v", err)
	}
}

// AdminConsoleOpen принимает пароль и код 2FA и отвечает пропуском, с которым браузер откроет WebSocket.
func (h *Handler) AdminConsoleOpen(w http.ResponseWriter, r *http.Request) {
	reply := func(status int, key, text string) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{key: text})
	}
	// Страница версии 1.9.0 пароль не спрашивала. Её запросы не считаем неверным паролем:
	// несколько таких закрыли бы вход на 15 минут.
	if !h.csrfOK(r) || !r.PostForm.Has("current_password") {
		reply(http.StatusForbidden, "error", "Страница устарела, обновите её.")
		return
	}
	user, err := appdb.GetUserByID(h.db, h.sessionInfo(r).UserID)
	if err != nil || user == nil {
		log.Printf("terminal: user lookup: %v", err)
		reply(http.StatusServiceUnavailable, "error", "База данных не ответила. Попробуйте позже.")
		return
	}
	target, err := loadTerminalTarget()
	if err != nil {
		reply(http.StatusForbidden, "error", "Терминал выключен на сервере.")
		return
	}
	if problem := terminalProblem(user, target); problem != "" {
		h.auditTerminal(r, user, false, "denied not allowed: "+problem)
		text := "Вам терминал не разрешён."
		if problem == "confirm" {
			text = "Терминал нужно подтвердить на сервере. Обновите страницу, на ней есть команда."
		}
		reply(http.StatusForbidden, "error", text)
		return
	}
	problem := h.checkOwnPassword(r, user)
	if problem == "" {
		problem = h.checkCode(user.ID, user.TOTPSecret, r.FormValue("totp_code"))
	}
	if problem != "" {
		h.auditTerminal(r, user, false, "denied "+problem)
		reply(http.StatusForbidden, "error", problem+".")
		return
	}
	reply(http.StatusOK, "ticket", h.terminals.issue(user))
}

// sameOrigin отсекает чужие сайты: cookie браузер приложит к WebSocket с любой страницы.
func (h *Handler) sameOrigin(r *http.Request) bool {
	origin, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || origin.Host == "" {
		return false
	}
	public, err := url.Parse(h.cfg.PublicURL)
	return strings.EqualFold(origin.Host, r.Host) || err == nil && strings.EqualFold(origin.Host, public.Host)
}

func (h *Handler) AdminConsoleWS(w http.ResponseWriter, r *http.Request) {
	websocket.Server{
		Handshake: func(_ *websocket.Config, r *http.Request) error {
			if !h.sameOrigin(r) {
				return errors.New("foreign origin")
			}
			return nil
		},
		Handler: h.serveTerminal,
	}.ServeHTTP(w, r)
}

// terminalMessage — сообщение от браузера. Пустое значит, что страница ещё открыта.
type terminalMessage struct {
	Ticket string `json:"ticket"`
	Input  string `json:"input"`
	Cols   int    `json:"cols"`
	Rows   int    `json:"rows"`
}

func (m terminalMessage) size() (rows, cols int) {
	return min(max(m.Rows, 2), 500), min(max(m.Cols, 10), 500)
}

// terminalScreen отправляет вывод сервера в браузер как есть, двоичными сообщениями.
type terminalScreen struct{ ws *websocket.Conn }

func (s terminalScreen) Write(p []byte) (int, error) {
	s.ws.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if err := websocket.Message.Send(s.ws, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (h *Handler) serveTerminal(ws *websocket.Conn) {
	defer ws.Close()
	ws.MaxPayloadBytes = terminalFrame
	r := ws.Request()
	finish := func(reason string) {
		ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = websocket.JSON.Send(ws, map[string]string{"closed": reason})
	}

	ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	var hello terminalMessage
	if err := websocket.JSON.Receive(ws, &hello); err != nil {
		return
	}
	user, ok := h.terminals.redeem(hello.Ticket, h.sessionInfo(r).UserID)
	if !ok {
		finish("Пропуск устарел, введите новый код.")
		return
	}
	target, err := loadTerminalTarget()
	if err != nil {
		finish("Терминал выключен на сервере.")
		return
	}
	client, err := target.dial()
	if err != nil {
		log.Printf("terminal: %s: %v", target.addr, err)
		h.auditTerminal(r, user, false, "failed "+terminalDialError(err))
		finish(terminalDialError(err))
		return
	}
	defer client.Close()

	link := h.terminals.add(user.ID)
	defer h.terminals.remove(user.ID, link)
	started := time.Now()
	h.auditTerminal(r, user, true, "open "+target.User+"@"+target.Host)
	reason, err := h.runTerminal(ws, client, link, user, hello)
	if err != nil {
		log.Printf("terminal: %v", err)
	}
	finish(reason)
	h.auditTerminal(r, user, true, fmt.Sprintf("close %s, %s", time.Since(started).Round(time.Second), reason))
}

// runTerminal связывает браузер с оболочкой и возвращает причину, по которой связь закончилась.
func (h *Handler) runTerminal(ws *websocket.Conn, client *ssh.Client, link *terminalLink, user *models.User, hello terminalMessage) (string, error) {
	const failed = "Не удалось открыть терминал на сервере."
	session, err := client.NewSession()
	if err != nil {
		return failed, err
	}
	defer session.Close()
	input, err := session.StdinPipe()
	if err != nil {
		return failed, err
	}
	session.Stdout, session.Stderr = terminalScreen{ws}, terminalScreen{ws}
	rows, cols := hello.size()
	if err := session.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{}); err != nil {
		return failed, err
	}
	if err := session.Start(terminalCommand(user.ID)); err != nil {
		return failed, err
	}

	var lastInput atomic.Int64
	lastInput.Store(time.Now().Unix())
	go func() { link.close(readTerminal(ws, session, input, &lastInput)) }()
	go func() {
		_ = session.Wait() // код выхода последней команды нам не важен
		link.close("Сеанс завершён.")
	}()

	started, recheck := time.Now(), time.NewTicker(terminalRecheck)
	defer recheck.Stop()
	for {
		select {
		case reason := <-link.closed:
			return reason, nil
		case <-recheck.C:
			switch {
			case time.Since(started) > terminalMaxTime:
				return "Терминал открыт дольше 8 часов.", nil
			case time.Since(time.Unix(lastInput.Load(), 0)) > terminalIdle:
				return "В терминале полчаса ничего не вводили.", nil
			case !h.terminalAllowed(user):
				return "Доступ к терминалу закрыт.", nil
			}
		}
	}
}

func readTerminal(ws *websocket.Conn, session *ssh.Session, input io.Writer, lastInput *atomic.Int64) string {
	for {
		ws.SetReadDeadline(time.Now().Add(terminalSilence))
		var m terminalMessage
		if err := websocket.JSON.Receive(ws, &m); err != nil {
			return "Связь с браузером прервалась."
		}
		if m.Cols > 0 {
			_ = session.WindowChange(m.size())
		}
		if m.Input != "" {
			lastInput.Store(time.Now().Unix())
			if _, err := io.WriteString(input, m.Input); err != nil {
				return "Сеанс завершён."
			}
		}
	}
}

// terminalAllowed проверяет, что с момента входа ничего не отозвали.
func (h *Handler) terminalAllowed(was *models.User) bool {
	target, err := loadTerminalTarget()
	if err != nil {
		return false
	}
	now, err := appdb.GetUserByID(h.db, was.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return true // база недоступна: терминал, возможно, для того и открыт, чтобы её поднять
	}
	return terminalProblem(now, target) == "" && now.PasswordHash == was.PasswordHash && now.TOTPSecret == was.TOTPSecret
}

// ─── Страница ─────────────────────────────────────────────────────────────────

type terminalHint struct{ Label, Command string }

type terminalPage struct {
	State   string // off, broken, denied, no2fa, confirm, ready
	Confirm bool   // no2fa: после настройки 2FA понадобится ещё и подтверждение на сервере
	Login   string // denied: логин для команды
	Target  *terminalTarget
	Hints   []terminalHint
}

func (h *Handler) terminalPage(user *models.User) terminalPage {
	target, err := loadTerminalTarget()
	if errors.Is(err, os.ErrNotExist) {
		return terminalPage{State: "off"}
	}
	if err != nil {
		log.Printf("terminal: %v", err)
		return terminalPage{State: "broken"}
	}
	if user == nil {
		return terminalPage{State: "denied"}
	}
	if problem := terminalProblem(user, target); problem != "" {
		return terminalPage{State: problem, Confirm: target.unconfirmed(user), Login: shellQuote(user.Username)}
	}
	return terminalPage{State: "ready", Target: target, Hints: target.hints()}
}

// shellQuote готовит строку к вставке в команду. Простые имена оставляет как есть.
func shellQuote(s string) string {
	plain := func(c rune) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._@-", c)
	}
	if s != "" && strings.TrimFunc(s, plain) == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (t *terminalTarget) hints() []terminalHint {
	sudo := ""
	if t.User != "root" {
		sudo = "sudo "
	}
	script := func(name, args string) string {
		return sudo + "bash " + shellQuote(t.Project+"/"+name) + " " + args
	}
	return []terminalHint{
		{"Контейнеры", sudo + "docker ps"},
		{"Журнал step-ui", sudo + "docker logs --tail 100 step-ui"},
		{"Журнал step-ca", sudo + "docker logs --tail 100 step-ca"},
		{"Диск и память", "df -h / && free -h"},
		{"Журнал обновлений", sudo + "journalctl -u step-ca-ui-update -n 50 --no-pager"},
		{"Бэкап", script("install.sh", "--mode backup")},
		{"Обновить", script("auto-update.sh", "--now")},
	}
}

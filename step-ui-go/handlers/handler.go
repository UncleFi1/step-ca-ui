package handlers

import (
	"database/sql"
	"encoding/gob"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/sessions"
	"step-ui/config"
	appdb "step-ui/db"
	"step-ui/models"
	"step-ui/security"
)

var StartedAt time.Time

// Версионирование — переопределяется через ldflags при сборке
var (
	Version   = "1.10.0"
	BuildDate = "2026-12-31"
	GitCommit = "unknown"
)

func init() {
	// Без регистрации типа gorilla/sessions не может записать сообщение в cookie,
	// и после редиректа оно молча пропадает.
	gob.Register(models.FlashMsg{})
}

type Handler struct {
	db    *sql.DB
	cfg   *config.Config
	store *sessions.CookieStore
	tmpls map[string]*template.Template

	updates   *updateChecker // nil — проверка новых версий выключена
	terminals terminals
	codes     usedCodes
	nonces    usedNonces
}

func New(db *sql.DB, cfg *config.Config, store *sessions.CookieStore) *Handler {
	h := &Handler{db: db, cfg: cfg, store: store, tmpls: make(map[string]*template.Template)}
	h.loadTemplates()
	if cfg.UpdateCheck {
		h.updates = newUpdateChecker(cfg.UpdateRepo)
	}
	return h
}

func (h *Handler) loadTemplates() {
	funcs := h.templateFuncs()
	pages := []string{
		"home",
		"dashboard",
		"certificates",
		"certificate_detail",
		"issue",
		"import",
		"windows",
		"provisioners",
		"history",
		"admin",
		"profile",
		"le_dashboard",
		"le_issue",
		"le_settings",
		"le_logs",
		"admin_users",
		"admin_user_profile",
		"admin_users_temp",
		"admin_activity",
		"admin_security",
		"admin_console",
		"admin_about",
		"admin_integrity",
		"admin_backup",
		"admin_notifications",
		"profile_2fa",
	}
	for _, page := range pages {
		baseFile := "templates/base.html"
		if len(page) >= 6 && page[:6] == "admin_" || page == "admin" {
			baseFile = "templates/admin_base.html"
		}
		t, err := template.New("base.html").Funcs(funcs).ParseFiles(
			baseFile,
			fmt.Sprintf("templates/%s.html", page),
		)
		if err != nil {
			log.Printf("template error (%s): %v", page, err)
			continue
		}
		h.tmpls[page] = t
	}
	for _, page := range []string{"login", "forgot_password", "reset_password", "change_password"} {
		file := fmt.Sprintf("templates/%s.html", page)
		if t, err := template.New(fmt.Sprintf("%s.html", page)).Funcs(funcs).ParseFiles(file); err == nil {
			h.tmpls[page] = t
		} else {
			log.Printf("%s template error: %v", page, err)
		}
	}
}

func (h *Handler) templateFuncs() template.FuncMap {
	return template.FuncMap{
		"daysLeft": func(t *time.Time) int {
			return daysLeftVal(t)
		},
		"certState":      certState,
		"certStateLabel": certStateLabel,
		"badgeClass": func(t *time.Time) string {
			d := daysLeftVal(t)
			if d <= 0 {
				return "danger"
			}
			if d <= 30 {
				return "warn"
			}
			return "ok"
		},
		"fmtTime": func(t *time.Time) string {
			if t == nil {
				return "—"
			}
			return t.Local().Format("2006-01-02 15:04")
		},
		"fmtLog": func(t time.Time) string {
			return t.Local().Format("2006-01-02 15:04:05")
		},
		"hasRole": func(role, minRole string) bool {
			return models.RoleLevel[role] >= models.RoleLevel[minRole]
		},
		"isActive": func(page, current string) string {
			if page == current {
				return "active"
			}
			return ""
		},
		"add": func(a, b int) int { return a + b },
		"sub": func(a, b int) int { return a - b },
		"deref": func(s *string) string {
			if s == nil {
				return "—"
			}
			return *s
		},
		"contains": func(arr []string, v string) bool {
			for _, s := range arr {
				if s == v {
					return true
				}
			}
			return false
		},
		"seq": func(start, end int) []int {
			var s []int
			for i := start; i <= end; i++ {
				s = append(s, i)
			}
			return s
		},
		"securityEventLabel": securityEventLabel,
		"securityEventBadge": securityEventBadge,
	}
}

func (h *Handler) sess(r *http.Request) *sessions.Session {
	s, err := h.store.Get(r, "step-ui")
	if err != nil {
		log.Printf("session decode failed: remote=%s host=%s path=%s err=%v", r.RemoteAddr, r.Host, r.URL.Path, err)
	}
	return s
}

func (h *Handler) sessionInfo(r *http.Request) *models.SessionInfo {
	s := h.sess(r)
	id, _ := s.Values["user_id"].(int)
	username, _ := s.Values["username"].(string)
	role, _ := s.Values["role"].(string)
	theme := "dark"
	if id > 0 {
		if u, err := appdb.GetUserByID(h.db, id); err == nil && u != nil && u.Theme != "" {
			theme = u.Theme
		}
	}
	return &models.SessionInfo{UserID: id, Username: username, Role: role, Theme: theme}
}

// maxFlashRunes — сообщение едет в cookie вместе с сессией, а она не длиннее
// 4096 байт. Не поместится сообщение — не сохранится и вся сессия.
const maxFlashRunes = 400

func (h *Handler) flash(w http.ResponseWriter, r *http.Request, t, text string) {
	if runes := []rune(text); len(runes) > maxFlashRunes {
		text = string(runes[:maxFlashRunes]) + "…"
	}
	s := h.sess(r)
	s.AddFlash(models.FlashMsg{Type: t, Text: text})
	if err := s.Save(r, w); err != nil {
		log.Printf("flash message is not saved: path=%s err=%v", r.URL.Path, err)
	}
}

// addMsg добавляет сообщение на страницу, которая показывается без редиректа.
func addMsg(data map[string]interface{}, t, text string) {
	msgs, _ := data["Msgs"].([]models.FlashMsg)
	data["Msgs"] = append(msgs, models.FlashMsg{Type: t, Text: text})
}

// showDBError предупреждает, что данные на странице неполные: без этого сбой базы
// выглядит так, будто сертификатов или пользователей просто нет.
func (h *Handler) showDBError(data map[string]interface{}, err error) {
	if err != nil {
		log.Printf("database: %v", err)
		addMsg(data, "err", "База данных не ответила, данные на странице неполные")
	}
}

func (h *Handler) popFlash(w http.ResponseWriter, r *http.Request) []models.FlashMsg {
	s := h.sess(r)
	flashes := s.Flashes()
	s.Save(r, w)
	var msgs []models.FlashMsg
	for _, f := range flashes {
		if m, ok := f.(models.FlashMsg); ok {
			msgs = append(msgs, m)
		}
	}
	return msgs
}

func (h *Handler) csrf(w http.ResponseWriter, r *http.Request) string {
	s, err := h.store.Get(r, "step-ui")
	if err != nil {
		log.Printf("session reset after decode failure: remote=%s host=%s path=%s err=%v", r.RemoteAddr, r.Host, r.URL.Path, err)
		s, _ = h.store.New(r, "step-ui")
	}
	token, ok := s.Values["csrf_token"].(string)
	if !ok || token == "" {
		token = security.GenerateToken()
		s.Values["csrf_token"] = token
		s.Save(r, w)
	}
	return token
}

func (h *Handler) csrfOK(r *http.Request) bool {
	s := h.sess(r)
	token := r.FormValue("csrf_token")
	sess, _ := s.Values["csrf_token"].(string)
	return token != "" && token == sess
}

func (h *Handler) requireCSRF(w http.ResponseWriter, r *http.Request, redirectTo string) bool {
	if h.csrfOK(r) {
		return true
	}
	h.flash(w, r, "err", "Ошибка сессии. Обновите страницу.")
	http.Redirect(w, r, redirectTo, http.StatusSeeOther)
	return false
}

func (h *Handler) base(w http.ResponseWriter, r *http.Request, activePage string) map[string]interface{} {
	data := map[string]interface{}{
		"Session":    h.sessionInfo(r),
		"Msgs":       h.popFlash(w, r),
		"ActivePage": activePage,
		"CSRFToken":  h.csrf(w, r),
	}
	if strings.HasPrefix(activePage, "admin") {
		data["Update"] = h.updateStatus()
	}
	return data
}

func (h *Handler) render(w http.ResponseWriter, page string, data map[string]interface{}) {
	tmpl, ok := h.tmpls[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	name := "layout"
	if page == "login" || page == "forgot_password" || page == "reset_password" || page == "change_password" {
		name = page + ".html"
	} else if page == "admin" || (len(page) >= 6 && page[:6] == "admin_") {
		name = "admin_layout"
	}
	if err := tmpl.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("render %s: %v", page, err)
	}
}

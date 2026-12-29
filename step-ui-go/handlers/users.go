package handlers

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	appdb "step-ui/db"
	"step-ui/security"
)

func validRole(role string) bool {
	return role == "viewer" || role == "manager" || role == "admin"
}

func checkUsername(name string) error {
	if name == "" {
		return errors.New("Логин не может быть пустым")
	}
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > 100 || strings.ContainsFunc(name, unicode.IsControl) {
		return errors.New("Логин длиннее 100 символов или содержит недопустимые")
	}
	if strings.Contains(name, ",") { // она разделяет логины в web-terminal.sh --login
		return errors.New("В логине не должно быть запятой")
	}
	return nil
}

// checkEmail принимает только сам адрес, без имени и переводов строки: он
// попадает в заголовки письма.
func checkEmail(email string) error {
	if email == "" {
		return nil
	}
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email || len(email) > 200 {
		return errors.New("Некорректный email")
	}
	return nil
}

// usersReturnPath не выпускает за пределы раздела пользователей: иначе ссылкой
// можно было бы увести администратора на чужой сайт.
func usersReturnPath(p string) string {
	if strings.HasPrefix(p, "/admin/users") && path.Clean(p) == p && !strings.ContainsAny(p, "\\?#") {
		return p
	}
	return "/admin/users"
}

// saveFailed сообщает, что изменение не записалось.
func (h *Handler) saveFailed(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("save failed: path=%s action=%s err=%v", r.URL.Path, r.FormValue("action"), err)
	h.flash(w, r, "err", "Не удалось сохранить: база данных вернула ошибку")
}

func (h *Handler) Users(w http.ResponseWriter, r *http.Request) {
	users, err := appdb.GetAllUsers(h.db)
	since := time.Now().Add(-24 * time.Hour)
	failCounts := map[int]int{}
	for _, u := range users {
		failCounts[u.ID] = appdb.GetFailCount(h.db, u, since)
	}
	data := h.base(w, r, "admin_users")
	h.showDBError(data, err)
	data["Users"] = users
	data["FailCounts"] = failCounts
	require2FA, err := appdb.GetRequire2FA(h.db)
	h.showDBError(data, err)
	data["Require2FA"] = require2FA
	h.render(w, "admin_users", data)
}

func (h *Handler) UsersPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/admin/users") {
		return
	}
	h.changeUser(w, r)
	http.Redirect(w, r, usersReturnPath(r.FormValue("return_to")), http.StatusFound)
}

func (h *Handler) changeUser(w http.ResponseWriter, r *http.Request) {
	switch r.FormValue("action") {
	case "create":
		username := trimStr(r.FormValue("username"))
		password := r.FormValue("password")
		role := r.FormValue("role")
		if username == "" || password == "" {
			h.flash(w, r, "err", "Заполните все поля")
			return
		}
		if err := checkUsername(username); err != nil {
			h.flash(w, r, "err", err.Error())
			return
		}
		if !validRole(role) {
			h.flash(w, r, "err", "Неизвестная роль")
			return
		}
		if ok, msg := security.ValidatePassword(password, username); !ok {
			h.flash(w, r, "err", msg)
			return
		}
		err := appdb.CreateUser(h.db, username, security.HashPassword(password), role)
		if appdb.IsDuplicate(err) {
			h.flash(w, r, "err", "Пользователь уже существует")
			return
		}
		if err != nil {
			h.saveFailed(w, r, err)
			return
		}
		h.auditSecurity(r, fmt.Sprintf("user.create target=%s role=%s", username, role))
		h.flash(w, r, "ok", "Пользователь "+username+" создан. При первом входе он задаст свой пароль")
		return

	case "unblock_ip":
		if ip := r.FormValue("target_ip"); ip != "" {
			security.RL.Clear(ip)
			h.auditSecurity(r, fmt.Sprintf("ip.unblock target=%s", ip))
			h.flash(w, r, "ok", fmt.Sprintf("IP %s разблокирован", ip))
		}
		return

	case "require_2fa":
		role := r.FormValue("role")
		if role != "" && !validRole(role) {
			h.flash(w, r, "err", "Неизвестная роль")
			return
		}
		if err := appdb.SetRequire2FA(h.db, role); err != nil {
			h.saveFailed(w, r, err)
			return
		}
		h.auditSecurity(r, "2fa.require role="+role)
		h.flash(w, r, "ok", "Требование 2FA сохранено")
		return
	}

	// Остальные действия меняют существующего пользователя.
	uid, _ := strconv.Atoi(r.FormValue("uid"))
	u, err := appdb.GetUserByID(h.db, uid)
	if err != nil {
		log.Printf("user uid=%d: %v", uid, err)
		h.flash(w, r, "err", "Пользователь не найден")
		return
	}
	self := uid == h.sessionInfo(r).UserID
	done := func(err error, audit, text string) {
		if err != nil {
			h.saveFailed(w, r, err)
			return
		}
		h.auditSecurity(r, fmt.Sprintf("%s target=%s uid=%d", audit, u.Username, uid))
		h.flash(w, r, "ok", text)
	}

	switch r.FormValue("action") {
	case "delete":
		if self {
			h.flash(w, r, "err", "Нельзя удалить себя")
			return
		}
		done(appdb.DeleteUser(h.db, uid), "user.delete", "Пользователь удалён, его события остались в журнале")

	case "change_role":
		role := r.FormValue("role")
		if self {
			h.flash(w, r, "err", "Нельзя изменить свою роль")
			return
		}
		if !validRole(role) {
			h.flash(w, r, "err", "Неизвестная роль")
			return
		}
		done(appdb.UpdateUserRole(h.db, uid, role), "user.change_role role="+role, "Роль обновлена")

	case "toggle_active":
		if self {
			h.flash(w, r, "err", "Нельзя заблокировать себя")
			return
		}
		if u.IsActive {
			done(appdb.UpdateUserActive(h.db, uid, false), "user.block", "Пользователь заблокирован")
			return
		}
		if u.ExpiresAt != nil && time.Now().After(*u.ExpiresAt) {
			h.flash(w, r, "err", "Срок временного пользователя истёк, создайте нового")
			return
		}
		done(appdb.UpdateUserActive(h.db, uid, true), "user.unblock", "Пользователь разблокирован")

	case "reset_password":
		if self {
			h.flash(w, r, "err", "Свой пароль меняйте в профиле")
			return
		}
		newPW := r.FormValue("new_password")
		if ok, msg := security.ValidatePassword(newPW, u.Username); !ok {
			h.flash(w, r, "err", msg)
			return
		}
		done(appdb.ResetUserPassword(h.db, uid, security.HashPassword(newPW), true), "user.reset_password", "Пароль сброшен. При входе пользователь задаст свой")

	case "reset_2fa":
		if self {
			h.flash(w, r, "err", "Свою 2FA отключайте в профиле")
			return
		}
		if !u.TOTPEnabled {
			h.flash(w, r, "err", "2FA у пользователя не включена")
			return
		}
		done(appdb.ResetUserTOTP(h.db, uid), "user.reset_2fa", "2FA сброшена. Пользователь войдёт по паролю и настроит её заново")
	}
}

func (h *Handler) UserProfile(w http.ResponseWriter, r *http.Request) {
	uid, _ := strconv.Atoi(chi.URLParam(r, "id"))
	u, _ := appdb.GetUserByID(h.db, uid)
	if u == nil {
		http.Redirect(w, r, "/admin/users", http.StatusFound)
		return
	}
	logs, logsErr := appdb.GetUserAuthLogs(h.db, u, 50)
	totalOK, totalFail, err := appdb.GetUserLoginStats(h.db, u)
	if err == nil {
		err = logsErr
	}
	ipBlocked := false
	if u.LastIP != nil && *u.LastIP != "" {
		ipBlocked = security.RL.IsBlocked(*u.LastIP)
	}
	data := h.base(w, r, "admin_users")
	h.showDBError(data, err)
	data["U"] = u
	data["Logs"] = logs
	data["TotalOK"] = totalOK
	data["TotalFail"] = totalFail
	data["IPBlocked"] = ipBlocked
	h.render(w, "admin_user_profile", data)
}

func (h *Handler) ProfileGet(w http.ResponseWriter, r *http.Request) {
	si := h.sessionInfo(r)
	u, _ := appdb.GetUserByID(h.db, si.UserID)
	data := h.base(w, r, "profile")
	data["U"] = u
	h.render(w, "profile", data)
}

func (h *Handler) ProfilePost(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/profile") {
		return
	}
	si := h.sessionInfo(r)
	action := r.FormValue("action")

	switch action {
	case "theme":
		theme := trimStr(r.FormValue("theme"))
		valid := map[string]bool{"dark": true, "light": true, "blue": true, "auto": true}
		if !valid[theme] {
			theme = "dark"
		}
		if err := appdb.UpdateUserTheme(h.db, si.UserID, theme); err != nil {
			h.flash(w, r, "err", "Ошибка сохранения темы")
		} else {
			h.flash(w, r, "ok", "Тема обновлена")
		}
		http.Redirect(w, r, "/profile", http.StatusFound)
		return

	case "update_info":
		username := trimStr(r.FormValue("username"))
		displayName := trimStr(r.FormValue("display_name"))
		email := trimStr(r.FormValue("email"))
		err := checkEmail(email)
		if err == nil && username != si.Username {
			err = checkUsername(username)
		}
		if err == nil && utf8.RuneCountInString(displayName) > 100 {
			err = errors.New("Имя длиннее 100 символов")
		}
		if err != nil {
			h.flash(w, r, "err", err.Error())
			http.Redirect(w, r, "/profile", http.StatusFound)
			return
		}
		err = appdb.UpdateUserInfo(h.db, si.UserID, username, displayName, email)
		if appdb.IsDuplicate(err) {
			h.flash(w, r, "err", "Пользователь с таким логином уже существует")
			http.Redirect(w, r, "/profile", http.StatusFound)
			return
		}
		if err != nil {
			h.saveFailed(w, r, err)
			http.Redirect(w, r, "/profile", http.StatusFound)
			return
		}
		if username != si.Username {
			h.auditSecurity(r, fmt.Sprintf("user.rename uid=%d new=%s", si.UserID, username))
		}
		// Обновляем username в сессии
		s := h.sess(r)
		s.Values["username"] = username
		s.Save(r, w)
		h.flash(w, r, "ok", "Профиль обновлён")
		http.Redirect(w, r, "/profile", http.StatusFound)
		return

	case "change_password", "":
		newPW := r.FormValue("new_password")
		confirm := r.FormValue("confirm_password")

		u, err := appdb.GetUserByID(h.db, si.UserID)
		if err != nil {
			log.Printf("password change: uid=%d: %v", si.UserID, err)
			h.flash(w, r, "err", "База данных не отвечает. Попробуйте позже.")
			http.Redirect(w, r, "/profile", http.StatusFound)
			return
		}
		if problem := h.checkOwnPassword(r, u); problem != "" {
			_ = appdb.LogAuth(h.db, u.Username, r.RemoteAddr, false, "Password change: "+problem)
			h.flash(w, r, "err", problem)
			http.Redirect(w, r, "/profile", http.StatusFound)
			return
		}
		if msg := newPasswordError(u, newPW, confirm); msg != "" {
			h.flash(w, r, "err", msg)
			http.Redirect(w, r, "/profile", http.StatusFound)
			return
		}
		if err := h.setOwnPassword(r, u, newPW); err != nil {
			h.saveFailed(w, r, err)
			http.Redirect(w, r, "/profile", http.StatusFound)
			return
		}
		h.flash(w, r, "ok", "Пароль изменён. На других устройствах нужно войти заново")
		http.Redirect(w, r, "/profile", http.StatusFound)
		return
	}

	http.Redirect(w, r, "/profile", http.StatusFound)
}

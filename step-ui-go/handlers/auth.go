package handlers

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	appdb "step-ui/db"
	mw "step-ui/middleware"
	"step-ui/models"
	"step-ui/security"
)

func (h *Handler) LoginGet(w http.ResponseWriter, r *http.Request) {
	ip := r.RemoteAddr
	data := h.base(w, r, "")
	if h.pending2FAUserID(r) > 0 {
		data["NeedTOTP"] = true
	}
	if security.RL.IsBlocked(ip) {
		data["Error"] = "Слишком много попыток. Подождите 15 минут."
		data["Blocked"] = true
	}
	h.render(w, "login", data)
}

func (h *Handler) LoginPost(w http.ResponseWriter, r *http.Request) {
	ip := r.RemoteAddr

	if security.RL.IsBlocked(ip) {
		data := h.base(w, r, "")
		data["Error"] = "Слишком много попыток. Подождите 15 минут."
		data["Blocked"] = true
		h.render(w, "login", data)
		return
	}

	if !h.csrfOK(r) {
		data := h.base(w, r, "")
		data["Error"] = "Ошибка сессии. Обновите страницу."
		h.render(w, "login", data)
		return
	}

	if uid := h.pending2FAUserID(r); uid > 0 {
		h.loginPost2FA(w, r, uid)
		return
	}

	username := trimStr(r.FormValue("username"))
	password := r.FormValue("password")

	user, err := appdb.GetUserByUsername(h.db, username)
	if err != nil {
		h.loginDBError(w, r, err)
		return
	}
	if user == nil {
		security.VerifyAbsentUser(password)
	}
	if user == nil || !security.VerifyPassword(password, user.PasswordHash) {
		h.loginFailed(w, r, user, username, "Неверный пароль", "Неверный логин или пароль")
		return
	}

	if !user.IsActive {
		appdb.LogAuth(h.db, username, ip, false, "Аккаунт заблокирован")
		h.flash(w, r, "err", "Аккаунт заблокирован. Обратитесь к администратору.")
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	if security.NeedsPasswordRehash(user.PasswordHash) && len(password) <= security.MaxPasswordBytes {
		hash := security.HashPassword(password)
		if err := appdb.RehashUserPassword(h.db, user.ID, hash); err != nil {
			log.Printf("password rehash: uid=%d: %v", user.ID, err)
		} else {
			user.PasswordHash = hash
		}
	}

	if user.TOTPEnabled {
		s := h.sess(r)
		s.Values["pending_2fa_user_id"] = user.ID
		s.Values["pending_2fa_expires"] = time.Now().Add(totpPendingTTL).Unix()
		s.Save(r, w)
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	h.completeLogin(w, r, user, "")
	http.Redirect(w, r, "/", http.StatusFound)
}

// loginDBError — база не ответила. Попытку не считаем: пароль никто не проверял.
func (h *Handler) loginDBError(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("login: %v", err)
	h.flash(w, r, "err", "База данных не отвечает. Попробуйте позже.")
	http.Redirect(w, r, "/login", http.StatusFound)
}

// loginFailed учитывает неудачную попытку: reason идёт в журнал, text — на экран.
// user — nil, если такого логина нет.
func (h *Handler) loginFailed(w http.ResponseWriter, r *http.Request, user *models.User, username, reason, text string) {
	ip, id := r.RemoteAddr, 0
	if user != nil {
		id = user.ID
	}
	security.RL.RegisterFor(ip, id)
	left := security.RL.Left(ip)
	appdb.LogAuth(h.db, username, ip, false, fmt.Sprintf("%s (%d попыток осталось)", reason, left))
	if left > 0 {
		h.flash(w, r, "err", fmt.Sprintf("%s. Осталось попыток: %d", text, left))
	} else {
		// Про блокировку страница входа скажет сама.
		h.notifyAsync("auth-burst:"+ip+":"+time.Now().Format("2006-01-02T15:04"), "auth.failed_burst", "warn",
			"Failed login burst",
			fmt.Sprintf("IP %s заблокирован после серии неудачных входов", ip),
			map[string]string{"username": username, "ip": ip})
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (h *Handler) loginPost2FA(w http.ResponseWriter, r *http.Request, uid int) {
	user, err := appdb.GetUserByID(h.db, uid)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		h.loginDBError(w, r, err)
		return
	}
	if user == nil || !user.IsActive || !user.TOTPEnabled {
		h.clearPending2FA(w, r)
		h.flash(w, r, "err", "Введите логин и пароль ещё раз")
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	value := r.FormValue("recovery_code")
	if value == "" {
		value = r.FormValue("totp_code")
	}
	problem, recovery := h.checkSecondFactor(user, value)
	switch problem {
	case "":
	case codeUsed, codesBlocked: // это не подбор, попытку не считаем
		appdb.LogAuth(h.db, user.Username, r.RemoteAddr, false, problem)
		h.flash(w, r, "err", problem)
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	default:
		h.loginFailed(w, r, user, user.Username, problem, problem)
		return
	}
	if !recovery {
		h.completeLogin(w, r, user, "")
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	h.completeLogin(w, r, user, appdb.RecoveryLoginReason)
	h.flash(w, r, "ok", "Вы вошли по резервному коду, больше он не подойдёт. Здесь можно получить новые коды или настроить 2FA заново")
	http.Redirect(w, r, mw.TwoFAPath, http.StatusFound)
}
func (h *Handler) pending2FAUserID(r *http.Request) int {
	s := h.sess(r)
	rawID, ok := s.Values["pending_2fa_user_id"].(int)
	if !ok || rawID <= 0 {
		return 0
	}
	exp, _ := s.Values["pending_2fa_expires"].(int64)
	if exp == 0 {
		if expStr, ok := s.Values["pending_2fa_expires"].(string); ok {
			exp, _ = strconv.ParseInt(expStr, 10, 64)
		}
	}
	if exp > 0 && time.Now().Unix() > exp {
		return 0
	}
	return rawID
}

func (h *Handler) clearPending2FA(w http.ResponseWriter, r *http.Request) {
	s := h.sess(r)
	delete(s.Values, "pending_2fa_user_id")
	delete(s.Values, "pending_2fa_expires")
	s.Save(r, w)
}

func (h *Handler) completeLogin(w http.ResponseWriter, r *http.Request, user *models.User, reason string) {
	security.RL.Forget(r.RemoteAddr, user.ID)
	s := h.sess(r)
	s.Values = map[interface{}]interface{}{}
	s.Values["user_id"] = user.ID
	s.Values["username"] = user.Username
	s.Values["role"] = user.Role
	s.Values["last_activity"] = time.Now().Unix()
	s.Values["csrf_token"] = security.GenerateToken()
	s.Values[mw.PasswordKey] = mw.SessionMark(user)
	if err := s.Save(r, w); err != nil {
		log.Printf("login: session is not saved: uid=%d err=%v", user.ID, err)
	}
	appdb.LogAuth(h.db, user.Username, r.RemoteAddr, true, reason)
	if err := appdb.UpdateUserLogin(h.db, user.Username, r.RemoteAddr); err != nil {
		log.Printf("login: last login is not saved: uid=%d err=%v", user.ID, err)
	}
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	si := h.sessionInfo(r)
	if si.UserID != 0 {
		appdb.LogAuth(h.db, si.Username, r.RemoteAddr, true, "Выход")
		h.terminals.closeFor(si.UserID, "Вы вышли из админ-панели.")
	}
	s := h.sess(r)
	s.Values = map[interface{}]interface{}{}
	s.Options.MaxAge = -1
	s.Save(r, w)
	http.Redirect(w, r, "/login", http.StatusFound)
}

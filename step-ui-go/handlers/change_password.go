package handlers

import (
	"net/http"

	appdb "step-ui/db"
	mw "step-ui/middleware"
	"step-ui/models"
	"step-ui/security"
)

// newPasswordError объясняет, почему такой пароль поставить нельзя. Пусто — можно.
func newPasswordError(u *models.User, newPW, confirm string) string {
	if newPW != confirm {
		return "Пароли не совпадают"
	}
	if ok, msg := security.ValidatePassword(newPW, u.Username); !ok {
		return msg
	}
	if security.VerifyPassword(newPW, u.PasswordHash) {
		return "Новый пароль совпадает с текущим"
	}
	return ""
}

// setOwnPassword сохраняет пароль, выбранный самим пользователем. Текущая сессия
// остаётся, остальные закроются.
func (h *Handler) setOwnPassword(r *http.Request, u *models.User, newPW string) error {
	hash := security.HashPassword(newPW)
	if err := appdb.UpdateUserPassword(h.db, u.ID, hash, false); err != nil {
		return err
	}
	u.PasswordHash = hash
	h.sess(r).Values[mw.PasswordKey] = mw.SessionMark(u)
	h.auditSecurity(r, "user.change_own_password")
	return nil
}

// ChangePasswordGet — страница после входа с выданным паролем. Остальные разделы
// закрывает mw.RequireLogin.
func (h *Handler) ChangePasswordGet(w http.ResponseWriter, r *http.Request) {
	u, err := appdb.GetUserByID(h.db, h.sessionInfo(r).UserID)
	if err != nil || !u.MustChangePassword {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	data := h.base(w, r, "")
	data["U"] = u
	data["MinLength"] = security.MinPasswordLength
	h.render(w, "change_password", data)
}

func (h *Handler) ChangePasswordPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, mw.ChangePasswordPath) {
		return
	}
	u, err := appdb.GetUserByID(h.db, h.sessionInfo(r).UserID)
	// Без текущего пароля его меняют только здесь, сразу после входа.
	if err != nil || !u.MustChangePassword {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	newPW := r.FormValue("new_password")
	if msg := newPasswordError(u, newPW, r.FormValue("confirm_password")); msg != "" {
		h.flash(w, r, "err", msg)
		http.Redirect(w, r, mw.ChangePasswordPath, http.StatusSeeOther)
		return
	}
	if err := h.setOwnPassword(r, u, newPW); err != nil {
		h.saveFailed(w, r, err)
		http.Redirect(w, r, mw.ChangePasswordPath, http.StatusSeeOther)
		return
	}
	h.flash(w, r, "ok", "Пароль изменён, теперь входите с ним")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

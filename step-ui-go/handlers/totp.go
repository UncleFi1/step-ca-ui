package handlers

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"image/png"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	appdb "step-ui/db"
	"step-ui/security"
)

const (
	totpIssuer     = "Step-CA UI"
	totpPendingTTL = 5 * time.Minute
)

func (h *Handler) Profile2FAGet(w http.ResponseWriter, r *http.Request) {
	si := h.sessionInfo(r)
	u, _ := appdb.GetUserByID(h.db, si.UserID)
	data := h.base(w, r, "profile")
	data["U"] = u
	h.render(w, "profile_2fa", data)
}

func (h *Handler) Profile2FAStart(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/profile/2fa") {
		return
	}
	si := h.sessionInfo(r)
	u, _ := appdb.GetUserByID(h.db, si.UserID)
	if u == nil {
		http.Redirect(w, r, "/profile", http.StatusFound)
		return
	}
	if u.TOTPEnabled {
		h.flash(w, r, "err", "2FA уже включена")
		http.Redirect(w, r, "/profile/2fa", http.StatusFound)
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      totpIssuer,
		AccountName: u.Username,
	})
	if err != nil {
		h.flash(w, r, "err", "Не удалось создать TOTP secret: "+err.Error())
		http.Redirect(w, r, "/profile/2fa", http.StatusFound)
		return
	}
	if err := appdb.UpdateUserTOTPPending(h.db, u.ID, key.Secret()); err != nil {
		h.flash(w, r, "err", "Не удалось сохранить TOTP secret")
	} else {
		h.flash(w, r, "ok", "Отсканируйте QR-код и подтвердите 6-значным кодом")
	}
	http.Redirect(w, r, "/profile/2fa", http.StatusFound)
}

func (h *Handler) Profile2FAQR(w http.ResponseWriter, r *http.Request) {
	si := h.sessionInfo(r)
	u, _ := appdb.GetUserByID(h.db, si.UserID)
	if u == nil || u.TOTPPendingSecret == "" || u.TOTPEnabled {
		http.NotFound(w, r)
		return
	}
	key, err := pendingTOTPKey(u.Username, u.TOTPPendingSecret)
	if err != nil {
		log.Printf("2FA QR: uid=%d: %v", u.ID, err)
		http.NotFound(w, r)
		return
	}
	img, err := key.Image(220, 220)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_ = png.Encode(w, img)
}

// pendingTOTPKey собирает ключ для QR-кода. В базе секрет лежит уже в base32, а
// Generate кодирует его сам: без раскодирования в QR попал бы другой секрет, и
// коды из приложения не подходили бы.
func pendingTOTPKey(username, secret string) (*otp.Key, error) {
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return nil, err
	}
	return totp.Generate(totp.GenerateOpts{Issuer: totpIssuer, AccountName: username, Secret: raw})
}

func (h *Handler) Profile2FAConfirm(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/profile/2fa") {
		return
	}
	si := h.sessionInfo(r)
	u, _ := appdb.GetUserByID(h.db, si.UserID)
	if u == nil || u.TOTPPendingSecret == "" || u.TOTPEnabled {
		h.flash(w, r, "err", "Нет активной настройки 2FA")
		http.Redirect(w, r, "/profile/2fa", http.StatusFound)
		return
	}
	code := strings.TrimSpace(r.FormValue("totp_code"))
	if !totp.Validate(code, u.TOTPPendingSecret) {
		h.flash(w, r, "err", "Неверный TOTP код")
		http.Redirect(w, r, "/profile/2fa", http.StatusFound)
		return
	}
	// Сначала коды, потом 2FA: иначе при сбое пользователь остался бы с включённой
	// 2FA, но без резервных кодов.
	recoveryCodes, hashes := generateRecoveryCodes(8)
	err := appdb.ReplaceRecoveryCodes(h.db, u.ID, hashes)
	if err == nil {
		err = appdb.EnableUserTOTP(h.db, u.ID, u.TOTPPendingSecret)
	}
	if err != nil {
		log.Printf("2FA enable: uid=%d: %v", u.ID, err)
		h.flash(w, r, "err", "Не удалось включить 2FA")
		http.Redirect(w, r, "/profile/2fa", http.StatusFound)
		return
	}
	u.TOTPEnabled = true
	u.TOTPSecret = u.TOTPPendingSecret
	u.TOTPPendingSecret = ""
	_ = appdb.LogAuth(h.db, u.Username, r.RemoteAddr, true, "2FA enabled")
	data := h.base(w, r, "profile")
	data["U"] = u
	data["RecoveryCodes"] = recoveryCodes
	h.render(w, "profile_2fa", data)
}

func (h *Handler) Profile2FADisable(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/profile/2fa") {
		return
	}
	si := h.sessionInfo(r)
	u, _ := appdb.GetUserByID(h.db, si.UserID)
	if u == nil || !u.TOTPEnabled {
		http.Redirect(w, r, "/profile/2fa", http.StatusFound)
		return
	}
	password := r.FormValue("current_password")
	code := strings.TrimSpace(r.FormValue("totp_code"))
	if !security.VerifyPassword(password, u.PasswordHash) {
		h.flash(w, r, "err", "Неверный текущий пароль")
		http.Redirect(w, r, "/profile/2fa", http.StatusFound)
		return
	}
	if !totp.Validate(code, u.TOTPSecret) {
		h.flash(w, r, "err", "Неверный TOTP код")
		http.Redirect(w, r, "/profile/2fa", http.StatusFound)
		return
	}
	if err := appdb.DisableUserTOTP(h.db, u.ID); err != nil {
		h.flash(w, r, "err", "Не удалось отключить 2FA")
	} else {
		_ = appdb.LogAuth(h.db, u.Username, r.RemoteAddr, true, "2FA disabled")
		h.flash(w, r, "ok", "2FA отключена")
	}
	http.Redirect(w, r, "/profile/2fa", http.StatusFound)
}

func generateRecoveryCodes(n int) ([]string, []string) {
	codes := make([]string, 0, n)
	hashes := make([]string, 0, n)
	for i := 0; i < n; i++ {
		raw := make([]byte, 9)
		if _, err := rand.Read(raw); err != nil {
			panic("random generator failed: " + err.Error())
		}
		hexed := strings.ToUpper(hex.EncodeToString(raw))
		code := fmt.Sprintf("%s-%s-%s", hexed[:6], hexed[6:12], hexed[12:18])
		codes = append(codes, code)
		hashes = append(hashes, security.HashPassword(code))
	}
	return codes, hashes
}

func (h *Handler) verifyRecoveryCode(userID int, code string) bool {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" {
		return false
	}
	hashes, err := appdb.GetUnusedRecoveryCodes(h.db, userID)
	if err != nil {
		return false
	}
	for id, hash := range hashes {
		if security.VerifyPassword(code, hash) {
			// Не погасили код — не пускаем: иначе он сработал бы и второй раз.
			used, err := appdb.UseRecoveryCode(h.db, id)
			if err != nil {
				log.Printf("recovery code: uid=%d: %v", userID, err)
			}
			return used
		}
	}
	return false
}

package handlers

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	appdb "step-ui/db"
	"step-ui/models"
	"step-ui/security"
)

const (
	passwordResetTTL         = 30 * time.Minute
	passwordResetLimitCount  = 3
	passwordResetLimitWindow = 15 * time.Minute
	passwordResetGenericInfo = "Запрос на восстановление обработан."
	smtpTimeout              = 30 * time.Second
)

var passwordResetRL = security.NewRateLimiter(passwordResetLimitCount, passwordResetLimitWindow, passwordResetLimitWindow)

func (h *Handler) ForgotPasswordGet(w http.ResponseWriter, r *http.Request) {
	h.render(w, "forgot_password", h.base(w, r, ""))
}

func (h *Handler) ForgotPasswordPost(w http.ResponseWriter, r *http.Request) {
	data := h.base(w, r, "")
	if !h.csrfOK(r) {
		data["Error"] = "Ошибка сессии. Обновите страницу."
		h.render(w, "forgot_password", data)
		return
	}
	ip := r.RemoteAddr
	if passwordResetRL.IsBlocked(ip) {
		data["Info"] = passwordResetGenericInfo
		_ = appdb.LogAuth(h.db, "password-reset", ip, false, "Password reset rate limited")
		h.render(w, "forgot_password", data)
		return
	}
	identifier := trimStr(r.FormValue("identifier"))
	if identifier == "" {
		data["Error"] = "Укажите логин или email."
		h.render(w, "forgot_password", data)
		return
	}
	passwordResetRL.Register(ip)

	generic := passwordResetGenericInfo
	user, err := appdb.GetUserByLoginOrEmail(h.db, identifier)
	if err != nil {
		log.Printf("password reset: %v", err)
		data["Error"] = "База данных не отвечает. Попробуйте позже."
		h.render(w, "forgot_password", data)
		return
	}
	if user == nil {
		_ = appdb.LogAuth(h.db, identifier, ip, false, "Password reset requested for unknown account")
		data["Info"] = generic
		h.render(w, "forgot_password", data)
		return
	}
	if !user.IsActive {
		_ = appdb.LogAuth(h.db, user.Username, ip, false, "Password reset requested for inactive account")
		data["Info"] = generic
		h.render(w, "forgot_password", data)
		return
	}
	if strings.TrimSpace(user.Email) == "" {
		_ = appdb.LogAuth(h.db, user.Username, ip, false, "Password reset requested but user email is empty")
		data["Info"] = generic
		h.render(w, "forgot_password", data)
		return
	}

	settings, err := appdb.GetNotificationSettings(h.db)
	if err != nil || !settings.SMTPEnabled || strings.TrimSpace(settings.SMTPHost) == "" || strings.TrimSpace(settings.SMTPFrom) == "" {
		_ = appdb.LogAuth(h.db, user.Username, ip, false, "Password reset requested but SMTP is not configured")
		data["Info"] = generic
		h.render(w, "forgot_password", data)
		return
	}

	rawToken := security.GenerateToken()
	tokenHash := passwordResetTokenHash(rawToken)
	_ = appdb.InvalidatePasswordResetTokens(h.db, user.ID)
	if err := appdb.CreatePasswordResetToken(h.db, user.ID, tokenHash, ip, time.Now().Add(passwordResetTTL)); err != nil {
		_ = appdb.LogAuth(h.db, user.Username, ip, false, "Password reset token creation failed")
		data["Info"] = generic
		h.render(w, "forgot_password", data)
		return
	}
	link := h.absoluteURL(r, "/reset-password?token="+url.QueryEscape(rawToken))
	// Письмо уходит в фоне: по времени ответа не должно быть видно, что такой
	// пользователь есть.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), smtpTimeout)
		defer cancel()
		if err := sendPasswordResetMail(ctx, settings, user.Email, link); err != nil {
			_ = appdb.LogAuth(h.db, user.Username, ip, false, "Password reset email failed: "+err.Error())
		} else {
			_ = appdb.LogAuth(h.db, user.Username, ip, true, "Password reset email sent")
		}
	}()
	data["Info"] = generic
	h.render(w, "forgot_password", data)
}

func (h *Handler) ResetPasswordGet(w http.ResponseWriter, r *http.Request) {
	data := h.base(w, r, "")
	token := trimStr(r.URL.Query().Get("token"))
	if !h.passwordResetTokenOK(token) {
		data["Error"] = "Ссылка сброса недействительна или истекла."
	} else {
		data["Token"] = token
	}
	h.render(w, "reset_password", data)
}

func (h *Handler) ResetPasswordPost(w http.ResponseWriter, r *http.Request) {
	data := h.base(w, r, "")
	if !h.csrfOK(r) {
		data["Error"] = "Ошибка сессии. Обновите страницу."
		h.render(w, "reset_password", data)
		return
	}
	token := trimStr(r.FormValue("token"))
	resetToken, err := appdb.GetValidPasswordResetToken(h.db, passwordResetTokenHash(token))
	if err != nil || resetToken == nil {
		data["Error"] = "Ссылка сброса недействительна или истекла."
		h.render(w, "reset_password", data)
		return
	}
	user, err := appdb.GetUserByID(h.db, resetToken.UserID)
	if err != nil || user == nil || !user.IsActive {
		data["Error"] = "Аккаунт недоступен."
		h.render(w, "reset_password", data)
		return
	}
	newPW := r.FormValue("new_password")
	if msg := newPasswordError(user, newPW, r.FormValue("confirm_password")); msg != "" {
		data["Error"] = msg
		data["Token"] = token
		h.render(w, "reset_password", data)
		return
	}
	// Гасим ссылку до смены пароля: она должна сработать только один раз.
	used, err := appdb.MarkPasswordResetTokenUsed(h.db, resetToken.ID)
	if err == nil && used {
		err = appdb.UpdateUserPassword(h.db, user.ID, security.HashPassword(newPW), false)
	}
	if err != nil || !used {
		log.Printf("password reset: uid=%d token used=%t err=%v", user.ID, used, err)
		data["Error"] = "Не удалось обновить пароль. Запросите новую ссылку."
		h.render(w, "reset_password", data)
		return
	}
	_ = appdb.InvalidatePasswordResetTokens(h.db, user.ID)
	_ = appdb.LogAuth(h.db, user.Username, r.RemoteAddr, true, "Password reset completed")
	h.flash(w, r, "ok", "Пароль обновлён. Войдите с новым паролем.")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *Handler) passwordResetTokenOK(token string) bool {
	if token == "" {
		return false
	}
	t, err := appdb.GetValidPasswordResetToken(h.db, passwordResetTokenHash(token))
	return err == nil && t != nil
}

func passwordResetTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// absoluteURL собирает ссылку для письма. Адрес берётся из настроек, а не из
// заголовка Host: его присылает клиент, и чужой человек мог бы заказать письмо со
// ссылкой на свой сайт и получить токен сброса.
func (h *Handler) absoluteURL(r *http.Request, path string) string {
	if h.cfg.PublicURL != "" {
		return h.cfg.PublicURL + path
	}
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	log.Printf("PUBLIC_URL and HOST_IP are empty: link is built from the request host %q", r.Host)
	return scheme + "://" + r.Host + path
}

func sendPasswordResetMail(ctx context.Context, s *models.NotificationSettings, to, link string) error {
	from, err := mail.ParseAddress(s.SMTPFrom)
	if err != nil {
		return fmt.Errorf("SMTP from: %w", err)
	}
	rcpt, err := mail.ParseAddress(to)
	if err != nil {
		return fmt.Errorf("user email: %w", err)
	}
	body := fmt.Sprintf("Password reset was requested for your Step-CA UI account.\r\n\r\nOpen this link within 30 minutes:\r\n%s\r\n\r\nIf you did not request this, ignore this email.\r\n", link)
	msg := []byte("From: " + from.String() + "\r\n" +
		"To: " + rcpt.String() + "\r\n" +
		"Subject: Step-CA UI password reset\r\n" +
		"Date: " + time.Now().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" + body)
	return sendSMTP(ctx, s, from.Address, rcpt.Address, msg)
}

func sendSMTP(ctx context.Context, s *models.NotificationSettings, from, to string, msg []byte) error {
	port := s.SMTPPort
	if port <= 0 {
		port = 587
	}
	mode := strings.ToLower(strings.TrimSpace(s.SMTPSecurity))
	if mode == "" {
		mode = "starttls"
	}
	tlsConfig := &tls.Config{ServerName: s.SMTPHost, MinVersion: tls.VersionTLS12}

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(s.SMTPHost, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	// Без срока на всё соединение замолчавший сервер держал бы отправку вечно.
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	if mode == "tls" {
		conn = tls.Client(conn, tlsConfig)
	}
	client, err := smtp.NewClient(conn, s.SMTPHost)
	if err != nil {
		return err
	}
	defer client.Close()
	if mode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("server does not advertise STARTTLS")
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return err
		}
	}
	if s.SMTPUsername != "" {
		if err := client.Auth(smtp.PlainAuth("", s.SMTPUsername, s.SMTPPassword, s.SMTPHost)); err != nil {
			return err
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// Письмо уже принято, ошибка прощания с сервером ничего не меняет.
	_ = client.Quit()
	return nil
}

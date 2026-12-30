package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	appdb "step-ui/db"
	"step-ui/models"
)

type notificationPayload struct {
	Type      string            `json:"type"`
	Severity  string            `json:"severity"`
	Title     string            `json:"title"`
	Message   string            `json:"message"`
	Timestamp time.Time         `json:"timestamp"`
	Source    string            `json:"source"`
	Version   string            `json:"version"`
	Meta      map[string]string `json:"meta,omitempty"`
}

func (h *Handler) AdminNotificationsGet(w http.ResponseWriter, r *http.Request) {
	data := h.base(w, r, "admin_notifications")
	settings, err := appdb.GetNotificationSettings(h.db)
	logs, lerr := appdb.GetNotificationLogs(h.db, 25)
	if err == nil {
		err = lerr
	}
	h.showDBError(data, err)
	if settings == nil {
		settings = &models.NotificationSettings{ExpiryDays: 30, SMTPPort: 587, SMTPSecurity: "starttls"}
	}
	data["Settings"] = settings
	data["Logs"] = logs
	h.render(w, "admin_notifications", data)
}

func (h *Handler) AdminNotificationsPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/admin/notifications") {
		return
	}
	if err := h.saveNotifications(r); err != nil {
		h.flash(w, r, "err", "Настройки не сохранены: "+err.Error())
	} else {
		h.flash(w, r, "ok", "Настройки уведомлений сохранены")
	}
	http.Redirect(w, r, "/admin/notifications", http.StatusSeeOther)
}

func (h *Handler) saveNotifications(r *http.Request) error {
	// Без текущих настроек сохранять нельзя: форма webhook не содержит SMTP, и он
	// был бы стёрт.
	settings, err := appdb.GetNotificationSettings(h.db)
	if err != nil {
		return err
	}
	expiryDays, _ := strconv.Atoi(r.FormValue("expiry_days"))
	settings.ExpiryDays = min(max(expiryDays, 1), 365)
	settings.WebhookEnabled = r.FormValue("webhook_enabled") == "on"
	settings.WebhookURL = trimStr(r.FormValue("webhook_url"))
	settings.NotifyExpiry = r.FormValue("notify_expiry") == "on"
	settings.NotifyFailures = r.FormValue("notify_failures") == "on"
	settings.NotifyAuthBurst = r.FormValue("notify_auth_burst") == "on"
	if r.Form.Has("smtp_host") {
		settings.SMTPEnabled = r.FormValue("smtp_enabled") == "on"
		settings.SMTPHost = trimStr(r.FormValue("smtp_host"))
		settings.SMTPUsername = trimStr(r.FormValue("smtp_username"))
		settings.SMTPFrom = trimStr(r.FormValue("smtp_from"))
		if password := trimStr(r.FormValue("smtp_password")); password != "" {
			settings.SMTPPassword = password
		}
		settings.SMTPPort, _ = strconv.Atoi(r.FormValue("smtp_port"))
		settings.SMTPSecurity = r.FormValue("smtp_security")
	}
	if err := checkNotifications(settings); err != nil {
		return err
	}
	if err := appdb.SaveNotificationSettings(h.db, settings); err != nil {
		return err
	}
	h.auditSecurity(r, fmt.Sprintf("notifications.save webhook_enabled=%t smtp_enabled=%t smtp_host=%s smtp_security=%s notify_expiry=%t notify_failures=%t notify_auth_burst=%t expiry_days=%d",
		settings.WebhookEnabled, settings.SMTPEnabled, settings.SMTPHost, settings.SMTPSecurity,
		settings.NotifyExpiry, settings.NotifyFailures, settings.NotifyAuthBurst, settings.ExpiryDays))
	return nil
}

func checkNotifications(s *models.NotificationSettings) error {
	if s.WebhookEnabled {
		u, err := url.Parse(s.WebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("адрес webhook должен начинаться с http:// или https://")
		}
	}
	switch s.SMTPSecurity {
	case "none", "starttls", "tls":
	default:
		s.SMTPSecurity = "starttls"
	}
	if s.SMTPPort < 1 || s.SMTPPort > 65535 {
		return errors.New("порт SMTP должен быть от 1 до 65535")
	}
	if s.SMTPEnabled {
		if s.SMTPHost == "" {
			return errors.New("укажите сервер SMTP")
		}
		if _, err := mail.ParseAddress(s.SMTPFrom); err != nil {
			return errors.New("укажите в поле From адрес отправителя")
		}
	}
	return nil
}
func (h *Handler) AdminNotificationsTest(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/admin/notifications") {
		return
	}
	settings, err := appdb.GetNotificationSettings(h.db)
	if err != nil {
		h.flash(w, r, "err", "Не удалось загрузить настройки: "+err.Error())
		http.Redirect(w, r, "/admin/notifications", http.StatusSeeOther)
		return
	}
	if !settings.WebhookEnabled || strings.TrimSpace(settings.WebhookURL) == "" {
		h.flash(w, r, "err", "Сначала включите webhook и укажите URL")
		http.Redirect(w, r, "/admin/notifications", http.StatusSeeOther)
		return
	}
	err = h.sendNotification(r.Context(), "", "system.test", "info", "Step-CA UI test notification", "Тестовая отправка webhook из админ-панели", map[string]string{
		"remote_addr": r.RemoteAddr,
	})
	if err != nil {
		h.auditSecurity(r, "notifications.test status=failed")
		h.flash(w, r, "err", "Webhook test failed: "+err.Error())
	} else {
		h.auditSecurity(r, "notifications.test status=sent")
		h.flash(w, r, "ok", "Webhook test отправлен")
	}
	http.Redirect(w, r, "/admin/notifications", http.StatusSeeOther)
}

func (h *Handler) notifyAsync(eventKey, eventType, severity, title, message string, meta map[string]string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		if err := h.sendNotification(ctx, eventKey, eventType, severity, title, message, meta); err != nil {
			log.Printf("notification %s failed: %v", eventType, err)
		}
	}()
}

func (h *Handler) sendNotification(ctx context.Context, eventKey, eventType, severity, title, message string, meta map[string]string) error {
	settings, err := appdb.GetNotificationSettings(h.db)
	if err != nil {
		return err
	}
	if !settings.WebhookEnabled || strings.TrimSpace(settings.WebhookURL) == "" {
		return nil
	}
	if !notificationAllowed(settings, eventType) {
		return nil
	}
	if eventKey != "" {
		if sent, err := appdb.NotificationSent(h.db, eventKey); err != nil || sent {
			return err
		}
	}

	payload := notificationPayload{
		Type:      eventType,
		Severity:  severity,
		Title:     title,
		Message:   message,
		Timestamp: time.Now(),
		Source:    "step-ca-ui",
		Version:   Version,
		Meta:      meta,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, settings.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return errors.New("webhook URL is invalid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "step-ca-ui/"+Version)

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	logEntry := &models.NotificationLog{
		EventKey:  eventKey,
		EventType: eventType,
		Severity:  severity,
		Title:     title,
		Message:   message,
	}
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			err = fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
		}
	}
	// В тексте ошибки есть полный адрес webhook, а в нём часто секретный токен.
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = fmt.Errorf("webhook: %w", urlErr.Err)
	}
	logEntry.Success = err == nil
	if err != nil {
		logEntry.Error = err.Error()
	}
	if lerr := appdb.AddNotificationLog(h.db, logEntry); lerr != nil {
		log.Printf("notification log is not saved: %v", lerr)
	}
	return err
}

func notificationAllowed(settings *models.NotificationSettings, eventType string) bool {
	switch {
	case strings.HasPrefix(eventType, "certificate.expir"):
		return settings.NotifyExpiry
	case strings.HasPrefix(eventType, "certificate.") && strings.HasSuffix(eventType, "_failed"):
		return settings.NotifyFailures
	case strings.HasPrefix(eventType, "auth."):
		return settings.NotifyAuthBurst
	default:
		return true
	}
}

func (h *Handler) StartNotificationWorker() {
	go func() {
		h.checkExpiringCertificates(context.Background())
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for range t.C {
			h.checkExpiringCertificates(context.Background())
		}
	}()
}

func (h *Handler) checkExpiringCertificates(ctx context.Context) {
	settings, err := appdb.GetNotificationSettings(h.db)
	if err != nil {
		log.Printf("expiry check: %v", err)
		return
	}
	if !settings.NotifyExpiry || settings.ExpiryDays <= 0 {
		return
	}
	certs, err := appdb.GetCerts(h.db, appdb.CertActive)
	if err != nil {
		log.Printf("expiry check: %v", err)
		return
	}
	now := time.Now()
	limit := now.Add(time.Duration(settings.ExpiryDays) * 24 * time.Hour)
	soon := func(t *time.Time) bool { return t != nil && !t.Before(now) && !t.After(limit) }
	listed := map[string]bool{}
	for _, c := range certs {
		if !soon(c.ExpiresAt) {
			continue
		}
		listed[c.Serial] = true
		eventKey := fmt.Sprintf("cert-expiry:%d:%s", c.ID, c.ExpiresAt.Format("2006-01-02"))
		days := daysLeftVal(c.ExpiresAt)
		err := h.sendNotification(ctx, eventKey, "certificate.expiring", "warn",
			"Certificate expires soon",
			fmt.Sprintf("Сертификат %s (%s) истекает через %d дн.", c.Name, c.Domain, days),
			map[string]string{
				"id":      strconv.Itoa(c.ID),
				"name":    c.Name,
				"domain":  c.Domain,
				"expires": c.ExpiresAt.Format(time.RFC3339),
			})
		if err != nil {
			log.Printf("expiry notification for %s: %v", c.Name, err)
		}
	}
	h.checkExpiringMachines(ctx, soon, listed)
}

// checkExpiringMachines: машина с Windows получила новый сертификат, но установить его не может.
// В общем списке действующим считается новый, поэтому о том, что она работает со старым, здесь
// узнаём от неё самой.
func (h *Handler) checkExpiringMachines(ctx context.Context, soon func(*time.Time) bool, listed map[string]bool) {
	machines, err := appdb.GetWinMachines(h.db)
	if err != nil {
		log.Printf("expiry check: %v", err)
		return
	}
	for _, m := range machines {
		if m.Status == appdb.WinBlocked || !soon(m.ExpiresAt) || listed[m.Serial] {
			continue
		}
		// Отозвали намеренно, на странице сертификатов: продлевать его никто не собирался.
		if c, err := appdb.GetCertBySerial(h.db, m.Serial); err == nil && c != nil && c.Status == appdb.CertRevoked {
			continue
		}
		err := h.sendNotification(ctx, fmt.Sprintf("machine-expiry:%s:%s", m.ID, m.ExpiresAt.Format("2006-01-02")), "certificate.expiring", "warn",
			"Certificate expires soon",
			fmt.Sprintf("Сертификат машины %s истекает через %d дн., продлить его она не смогла. Причина на странице «Машины с Windows»", m.Name, daysLeftVal(m.ExpiresAt)),
			map[string]string{"name": m.Name, "domain": m.Name, "expires": m.ExpiresAt.Format(time.RFC3339)})
		if err != nil {
			log.Printf("expiry notification for %s: %v", m.Name, err)
		}
	}
}

package handlers

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	appdb "step-ui/db"
	"step-ui/le"
	"step-ui/models"
)

// ─── Dashboard ────────────────────────────────────────────────────────────────

func (h *Handler) LEDashboard(w http.ResponseWriter, r *http.Request) {
	data := h.base(w, r, "le")
	certs, err := appdb.GetLECerts(h.db)
	total, active, expiringSoon, expired, serr := appdb.GetLEStats(h.db)
	if err == nil {
		err = serr
	}
	logs, lerr := appdb.GetLELogs(h.db, "", 20)
	if err == nil {
		err = lerr
	}
	h.showDBError(data, err)
	data["LECerts"] = certs
	data["LETotal"] = total
	data["LEActive"] = active
	data["LEExpiring"] = expiringSoon
	data["LEExpired"] = expired
	data["LELogs"] = logs
	h.render(w, "le_dashboard", data)
}

// ─── Issue ────────────────────────────────────────────────────────────────────

// renderLE показывает страницу, которой нужны настройки Let's Encrypt.
func (h *Handler) renderLE(w http.ResponseWriter, r *http.Request, page, active string) {
	data := h.base(w, r, active)
	settings, err := appdb.GetLESettings(h.db)
	h.showDBError(data, err)
	if settings == nil {
		settings = &models.LESettings{Provider: "http01"}
	}
	data["LESettings"] = settings
	h.render(w, page, data)
}

func (h *Handler) LEIssueGet(w http.ResponseWriter, r *http.Request) {
	h.renderLE(w, r, "le_issue", "le-issue")
}

func (h *Handler) LEIssuePost(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/le/issue") {
		return
	}
	fail := func(text string) {
		h.flash(w, r, "err", text)
		http.Redirect(w, r, "/le/issue", http.StatusFound)
	}
	cert := &models.LECertificate{
		Email:     trimStr(r.FormValue("email")),
		Provider:  r.FormValue("provider"),
		AutoRenew: r.FormValue("auto_renew") == "on",
	}
	var err error
	if cert.Domain, err = le.CheckDomain(r.FormValue("domain"), cert.Provider); err != nil {
		fail("Домен: " + err.Error())
		return
	}
	if cert.Email == "" {
		fail("Укажите email")
		return
	}
	if err := checkEmail(cert.Email); err != nil {
		fail(err.Error())
		return
	}
	cert.ID, err = appdb.CreateLECert(h.db, cert.Domain, cert.Email, cert.Provider, cert.AutoRenew)
	if appdb.IsDuplicate(err) {
		fail("Сертификат для этого домена уже существует")
		return
	}
	if err != nil {
		log.Printf("le issue %s: %v", cert.Domain, err)
		fail("Не удалось сохранить запись: база данных не ответила")
		return
	}
	appdb.AddLELog(h.db, cert.Domain, "issue", "Начало выпуска сертификата")
	go h.processLE(cert, "issue")

	h.flash(w, r, "ok", fmt.Sprintf("Выпуск сертификата для %s запущен! Статус обновится через минуту.", cert.Domain))
	http.Redirect(w, r, "/le", http.StatusFound)
}

// StartLERenewer включает автоматическое обновление. Оно идёт через processLE,
// чтобы о неудаче приходило такое же уведомление, как при запуске вручную.
func (h *Handler) StartLERenewer() { le.StartRenewer(h.db, h.processLE) }

func (h *Handler) processLE(cert *models.LECertificate, action string) {
	if err := le.Process(h.db, cert, action); err != nil {
		h.notifyAsync("", "certificate."+action+"_failed", "error",
			"Let's Encrypt "+action+" failed",
			fmt.Sprintf("Не удалось получить сертификат Let's Encrypt для %s: %s", cert.Domain, err.Error()),
			map[string]string{"domain": cert.Domain, "provider": cert.Provider})
	}
}

// ─── Renew ────────────────────────────────────────────────────────────────────

// leCert находит сертификат из адреса страницы. Если его нет, отвечает сам и
// возвращает nil.
func (h *Handler) leCert(w http.ResponseWriter, r *http.Request) *models.LECertificate {
	id, _ := strconv.Atoi(chi.URLParam(r, "id"))
	cert, err := appdb.GetLECert(h.db, id)
	if err != nil {
		log.Printf("le certificate id=%d: %v", id, err)
	}
	if cert == nil {
		h.flash(w, r, "err", "Сертификат не найден")
		http.Redirect(w, r, "/le", http.StatusFound)
	}
	return cert
}

// leDone возвращает на список с итогом действия.
func (h *Handler) leDone(w http.ResponseWriter, r *http.Request, err error, okText string) {
	if err != nil {
		log.Printf("le %s: %v", r.URL.Path, err)
		h.flash(w, r, "err", "Не удалось сохранить изменения: база данных не ответила")
	} else {
		h.flash(w, r, "ok", okText)
	}
	http.Redirect(w, r, "/le", http.StatusFound)
}

func (h *Handler) LERenew(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/le") {
		return
	}
	cert := h.leCert(w, r)
	if cert == nil {
		return
	}
	started, err := appdb.StartLECert(h.db, cert.ID)
	if err == nil && !started {
		h.flash(w, r, "err", "Этот сертификат уже выпускается, дождитесь результата")
		http.Redirect(w, r, "/le", http.StatusFound)
		return
	}
	if err == nil {
		appdb.AddLELog(h.db, cert.Domain, "renew", "Ручное обновление запущено")
		go h.processLE(cert, "renew")
	}
	h.leDone(w, r, err, "Обновление запущено!")
}

// ─── Delete ───────────────────────────────────────────────────────────────────

func (h *Handler) LEDelete(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/le") {
		return
	}
	cert := h.leCert(w, r)
	if cert == nil {
		return
	}
	if err := h.deleteLE(cert); err != nil {
		h.flash(w, r, "err", "Сертификат не удалён: "+err.Error())
	} else {
		appdb.AddLELog(h.db, cert.Domain, "delete", "Сертификат удалён вместе с файлами")
		h.auditSecurity(r, fmt.Sprintf("le.delete id=%d domain=%s", cert.ID, cert.Domain))
		h.flash(w, r, "ok", "Сертификат и закрытый ключ удалены")
	}
	http.Redirect(w, r, "/le", http.StatusFound)
}

// deleteLE стирает файлы раньше записи: если они не удалились, запись останется
// на странице и удаление можно повторить. Иначе ключ лежал бы на диске незаметно.
func (h *Handler) deleteLE(cert *models.LECertificate) error {
	// Занимаем запись, чтобы идущий выпуск не положил ключ обратно.
	free, err := appdb.StartLECert(h.db, cert.ID)
	if err == nil && !free {
		return errors.New("он сейчас выпускается, дождитесь результата")
	}
	if err != nil {
		log.Printf("le delete id=%d: %v", cert.ID, err)
		return errors.New("база данных не ответила")
	}
	text := "файлы не стёрлись, подробности в журнале контейнера"
	if err = le.RemoveFiles(cert.Domain); err == nil {
		text = "файлы стёрты, но запись осталась: база данных не ответила. Повторите удаление"
		err = appdb.DeleteLECert(h.db, cert.ID)
	}
	if err == nil {
		return nil
	}
	log.Printf("le delete id=%d domain=%s: %v", cert.ID, cert.Domain, err)
	if err := appdb.UpdateLECertStatus(h.db, cert.ID, "error", "Удаление не завершено: "+text); err != nil {
		log.Printf("le delete id=%d: status is not saved: %v", cert.ID, err)
	}
	return errors.New(text)
}

// ─── Toggle AutoRenew ─────────────────────────────────────────────────────────

func (h *Handler) LEToggleAutoRenew(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/le") {
		return
	}
	cert := h.leCert(w, r)
	if cert == nil {
		return
	}
	text := "Авто-обновление включено"
	if cert.AutoRenew {
		text = "Авто-обновление отключено"
	}
	h.leDone(w, r, appdb.UpdateLECertAutoRenew(h.db, cert.ID, !cert.AutoRenew), text)
}

// ─── Download ─────────────────────────────────────────────────────────────────

func (h *Handler) serveLEFile(w http.ResponseWriter, r *http.Request, cert *models.LECertificate, path, ext string) {
	path, err := certFileInDir(le.LEDirectory, path)
	if err != nil {
		log.Printf("le download: id=%d: %v", cert.ID, err)
		h.flash(w, r, "err", "Файла нет на диске. Обновите сертификат, и он появится")
		http.Redirect(w, r, "/le", http.StatusFound)
		return
	}
	if ext == ".key" {
		h.auditSecurity(r, fmt.Sprintf("le.key_download id=%d domain=%s", cert.ID, cert.Domain))
	}
	w.Header().Set("Content-Disposition", attachment(cert.Domain+ext))
	http.ServeFile(w, r, path)
}

func (h *Handler) LEDownloadCert(w http.ResponseWriter, r *http.Request) {
	if cert := h.leCert(w, r); cert != nil {
		h.serveLEFile(w, r, cert, cert.CertPath, ".crt")
	}
}

func (h *Handler) LEDownloadKey(w http.ResponseWriter, r *http.Request) {
	if cert := h.leCert(w, r); cert != nil {
		h.serveLEFile(w, r, cert, cert.KeyPath, ".key")
	}
}

// ─── Settings ─────────────────────────────────────────────────────────────────

func (h *Handler) LESettingsGet(w http.ResponseWriter, r *http.Request) {
	h.renderLE(w, r, "le_settings", "le-settings")
}

func (h *Handler) LESettingsPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/le/settings") {
		return
	}
	if err := h.saveLESettings(r); err != nil {
		h.flash(w, r, "err", "Настройки не сохранены: "+err.Error())
	} else {
		h.flash(w, r, "ok", "Настройки сохранены")
	}
	http.Redirect(w, r, "/le/settings", http.StatusFound)
}

func (h *Handler) saveLESettings(r *http.Request) error {
	settings, err := appdb.GetLESettings(h.db)
	if err != nil {
		return err
	}
	settings.Email = trimStr(r.FormValue("email"))
	if err := checkEmail(settings.Email); err != nil {
		return err
	}
	settings.Provider = r.FormValue("provider")
	if !le.Providers[settings.Provider] {
		return fmt.Errorf("способ проверки %q не поддерживается", settings.Provider)
	}
	// Токен на страницу не выводится, поэтому пустое поле означает «не менять».
	if token := trimStr(r.FormValue("cf_token")); token != "" {
		settings.CFToken = token
	} else if r.FormValue("cf_token_clear") == "on" {
		settings.CFToken = ""
	}
	if err := appdb.SaveLESettings(h.db, settings); err != nil {
		return err
	}
	h.auditSecurity(r, fmt.Sprintf("le.settings.save provider=%s email=%s cf_configured=%t",
		settings.Provider, settings.Email, settings.CFToken != ""))
	return nil
}

// ─── Logs ─────────────────────────────────────────────────────────────────────

func (h *Handler) LELogs(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("domain")
	logs, err := appdb.GetLELogs(h.db, domain, 100)
	data := h.base(w, r, "le-logs")
	h.showDBError(data, err)
	data["LELogs"] = logs
	data["FilterDomain"] = domain
	h.render(w, "le_logs", data)
}

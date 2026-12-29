package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	appdb "step-ui/db"
	"step-ui/files"
	"step-ui/models"
)

// certFilesMu — файлы сертификатов меняет одна операция за раз. Иначе двойной
// щелчок по «Перевыпустить» перемешал бы сертификат от одного запуска с ключом
// от другого.
var certFilesMu sync.Mutex

func (h *Handler) Home(w http.ResponseWriter, r *http.Request) {
	// Быстрая статистика по активным сертификатам
	certs, err := appdb.GetCerts(h.db, appdb.CertActive)
	var activeCount, expiringCount int
	for _, c := range certs {
		d := daysLeftVal(c.ExpiresAt)
		if d > 0 && d <= 30 {
			expiringCount++
		}
		if d > 0 {
			activeCount++
		}
	}

	var leCount int
	h.db.QueryRow("SELECT COUNT(*) FROM le_certificates WHERE expires_at > NOW()").Scan(&leCount)

	data := h.base(w, r, "home")
	h.showDBError(data, err)
	data["CAOnline"] = h.caOnline()
	data["Uptime"] = fmtUptime(time.Since(StartedAt))
	data["ActiveCerts"] = activeCount
	data["ExpiringCerts"] = expiringCount
	data["LECerts"] = leCount
	data["Version"] = Version
	h.render(w, "home", data)
}

func (h *Handler) Dashboard(w http.ResponseWriter, r *http.Request) {
	certs, err := appdb.GetCerts(h.db, appdb.CertActive)
	total := len(certs)
	okC, warnC, expC := 0, 0, 0
	for _, c := range certs {
		d := daysLeftVal(c.ExpiresAt)
		if d <= 0 {
			expC++
		} else if d <= 30 {
			warnC++
		} else {
			okC++
		}
	}

	// ── Активность CA за периоды ──
	act := map[string]map[string]int{
		"24h": dashCountActions(h.db, 24*time.Hour),
		"7d":  dashCountActions(h.db, 7*24*time.Hour),
		"30d": dashCountActions(h.db, 30*24*time.Hour),
	}

	// ── Общая статистика ──
	var allCerts, leCerts, usersCount int
	h.db.QueryRow("SELECT COUNT(*) FROM certificates").Scan(&allCerts)
	h.db.QueryRow("SELECT COUNT(*) FROM le_certificates").Scan(&leCerts)
	h.db.QueryRow("SELECT COUNT(*) FROM users WHERE is_active = true").Scan(&usersCount)

	// ── Аптайм сервера ──
	uptime := time.Since(StartedAt)

	data := h.base(w, r, "dash")
	h.showDBError(data, err)
	data["Certs"] = certs
	data["Total"] = total
	data["OkC"] = okC
	data["WarnC"] = warnC
	data["ExpC"] = expC
	data["Activity"] = act
	data["AllCerts"] = allCerts
	data["LECerts"] = leCerts
	data["UsersCount"] = usersCount
	data["Uptime"] = fmtUptime(uptime)
	data["StartedAt"] = StartedAt.Format("2006-01-02 15:04")
	data["Version"] = Version
	data["BuildDate"] = BuildDate
	data["GitCommit"] = GitCommit
	h.render(w, "dashboard", data)
}

// ─── helper: считает действия по типам за последний период ──────────────────
func dashCountActions(db *sql.DB, since time.Duration) map[string]int {
	result := map[string]int{"issue": 0, "renew": 0, "revoke": 0, "import": 0, "total": 0}
	rows, err := db.Query(
		`SELECT action, COUNT(*) FROM cert_history WHERE created_at >= $1 GROUP BY action`,
		time.Now().Add(-since),
	)
	if err != nil {
		return result
	}
	defer rows.Close()
	for rows.Next() {
		var action string
		var count int
		if err := rows.Scan(&action, &count); err == nil {
			if _, ok := result[action]; ok {
				result[action] = count
			}
			result["total"] += count
		}
	}
	return result
}

// ─── helper: форматирует длительность ───────────────────────────────────────
func fmtUptime(d time.Duration) string {
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dд %dч %dм", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dч %dм", hours, mins)
	}
	return fmt.Sprintf("%dм", mins)
}

func (h *Handler) Certificates(w http.ResponseWriter, r *http.Request) {
	certs, err := appdb.GetCerts(h.db, "")
	data := h.base(w, r, "certs")
	h.showDBError(data, err)
	data["Certs"] = certs
	h.render(w, "certificates", data)
}

// certFromURL возвращает nil, если записи нет или база не ответила.
func (h *Handler) certFromURL(r *http.Request) *models.Certificate {
	id, _ := strconv.Atoi(chi.URLParam(r, "id"))
	c, err := appdb.GetCert(h.db, id)
	if err != nil {
		log.Printf("certificate id=%d: %v", id, err)
	}
	return c
}

// logHistory пишет действие в историю. Само действие уже выполнено, поэтому
// ошибка записи его не отменяет.
func (h *Handler) logHistory(r *http.Request, action, name, domain, details string) {
	si := h.sessionInfo(r)
	if err := appdb.InsertHistory(h.db, action, name, domain, details, si.Username, si.Role); err != nil {
		log.Printf("history %s %s: %v", action, name, err)
	}
}

// pathConflict не даёт затереть чужой сертификат вместе с ключом: папка
// называется по имени, и одноимённые сертификаты попали бы в одну и ту же.
func (h *Handler) pathConflict(certPath, name, domain string) error {
	c, err := appdb.GetActiveCertByPath(h.db, certPath)
	if err != nil {
		return err
	}
	if c != nil && (c.Name != name || c.Domain != domain) {
		return fmt.Errorf("в папке с таким названием уже лежит сертификат %s для %s. Выберите другое название", c.Name, c.Domain)
	}
	return nil
}

func (h *Handler) IssueGet(w http.ResponseWriter, r *http.Request) {
	h.render(w, "issue", h.base(w, r, "issue"))
}

func (h *Handler) IssuePost(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/issue") {
		return
	}
	name := trimStr(r.FormValue("name"))
	domain := trimStr(r.FormValue("domain"))
	fail := func(text string) {
		data := h.base(w, r, "issue")
		addMsg(data, "err", text)
		h.render(w, "issue", data)
	}
	if name == "" || domain == "" {
		fail("Заполните все поля")
		return
	}
	if err := checkSubject(domain); err != nil {
		fail("Домен: " + err.Error())
		return
	}
	policy, err := normalizeIssuePolicy(r.FormValue("template"), r.FormValue("duration"), r.FormValue("key_type"), domain)
	if err != nil {
		fail("Ошибка policy: " + err.Error())
		return
	}

	certFilesMu.Lock()
	defer certFilesMu.Unlock()
	certDir, err := h.newCertDir(name)
	if err != nil {
		log.Printf("issue: certificate dir for %q: %v", name, err)
		fail("Не удалось создать папку сертификата. Проверьте название")
		return
	}
	certPath := filepath.Join(certDir, "certificate.crt")
	keyPath := filepath.Join(certDir, "private.key")
	if err := h.pathConflict(certPath, name, domain); err != nil {
		fail("Ошибка: " + err.Error())
		return
	}
	spec := certSpec{Subject: domain, Duration: policy.Duration, KeyType: policy.KeyType}
	if err := issueCert(spec, certPath, keyPath, h.cfg); err != nil {
		h.notifyAsync("", "certificate.issue_failed", "error",
			"Certificate issue failed",
			fmt.Sprintf("Не удалось выпустить сертификат %s для %s: %s", name, domain, err.Error()),
			map[string]string{"name": name, "domain": domain, "template": policy.Template, "key_type": policy.KeyType})
		fail("Ошибка: " + err.Error())
		return
	}
	h.logHistory(r, "issue", name, domain, fmt.Sprintf("Шаблон: %s, тип: %s, срок: %s", policy.Template, policy.KeyType, policy.Duration))
	if err := h.saveIssued(name, domain, certPath, keyPath); err != nil {
		log.Printf("issue: %s is not saved: %v", certPath, err)
		h.flash(w, r, "err", fmt.Sprintf("Сертификат %s выпущен, но не записан в базу. Файлы лежат в %s, добавьте их через «Импорт → Сканировать сервер»", name, certDir))
	} else {
		h.flash(w, r, "ok", fmt.Sprintf("Сертификат %s для %s выпущен (%s)!", name, domain, policy.KeyType))
	}
	http.Redirect(w, r, "/issue", http.StatusFound)
}

func (h *Handler) Renew(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/certificates") {
		return
	}
	if err := h.renew(r); err != nil {
		h.flash(w, r, "err", "Сертификат не перевыпущен: "+err.Error())
	} else {
		h.flash(w, r, "ok", "Сертификат перевыпущен")
	}
	http.Redirect(w, r, "/certificates", http.StatusFound)
}

func (h *Handler) renew(r *http.Request) error {
	certFilesMu.Lock()
	defer certFilesMu.Unlock()
	c := h.certFromURL(r)
	if c == nil {
		return errors.New("запись не найдена")
	}
	if c.CertPath == "" || c.KeyPath == "" {
		return errors.New("его файлы не хранятся на сервере. Выпустите новый сертификат")
	}
	// Перевыпуск перезаписывает файлы, поэтому чужие пути из базы не трогаем.
	for _, p := range []string{c.CertPath, c.KeyPath} {
		if _, err := pathInCertsDir(h.cfg.CertsDir, p); err != nil {
			log.Printf("renew refused: cert id=%d path=%q: %v", c.ID, p, err)
			return errors.New("его файлы лежат вне каталога " + h.cfg.CertsDir)
		}
	}
	spec, err := renewSpec(c)
	if err != nil {
		return err
	}
	if err := issueCert(spec, c.CertPath, c.KeyPath, h.cfg); err != nil {
		h.notifyAsync("", "certificate.renew_failed", "error",
			"Certificate renew failed",
			fmt.Sprintf("Не удалось перевыпустить сертификат %s для %s: %s", c.Name, c.Domain, err.Error()),
			map[string]string{"id": strconv.Itoa(c.ID), "name": c.Name, "domain": c.Domain, "key_type": spec.KeyType})
		return err
	}
	h.logHistory(r, "renew", c.Name, c.Domain, fmt.Sprintf("Перевыпуск, тип: %s, срок: %s", spec.KeyType, spec.Duration))
	if err := h.saveIssued(c.Name, c.Domain, c.CertPath, c.KeyPath); err != nil {
		log.Printf("renew: %s is not saved: %v", c.CertPath, err)
		return errors.New("новые файлы уже на диске, но запись в базу не удалась. Добавьте их через «Импорт → Сканировать сервер»")
	}
	return nil
}

func (h *Handler) Revoke(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/certificates") {
		return
	}
	if text, err := h.revoke(r); err != nil {
		h.flash(w, r, "err", "Сертификат не отозван: "+err.Error())
	} else {
		h.flash(w, r, "ok", text)
	}
	http.Redirect(w, r, "/certificates", http.StatusFound)
}

// revoke отзывает сертификат и меняет статус только после ответа CA.
func (h *Handler) revoke(r *http.Request) (string, error) {
	certFilesMu.Lock()
	defer certFilesMu.Unlock()
	c := h.certFromURL(r)
	if c == nil {
		return "", errors.New("запись не найдена")
	}
	if c.Status == appdb.CertRevoked {
		return "Сертификат уже отозван", nil
	}
	if h.issuedByOtherCA(c) {
		return "", errors.New("его выпустил другой центр сертификации, отозвать его можно только там")
	}
	if err := revokeSerial(c.Serial, h.cfg); err != nil {
		log.Printf("revoke: cert id=%d serial=%s: %v", c.ID, c.Serial, err)
		h.notifyAsync("", "certificate.revoke_failed", "error",
			"Certificate revoke failed",
			fmt.Sprintf("Не удалось отозвать сертификат %s для %s: %s", c.Name, c.Domain, err.Error()),
			map[string]string{"id": strconv.Itoa(c.ID), "name": c.Name, "domain": c.Domain, "serial": c.Serial})
		return "", err
	}
	h.logHistory(r, "revoke", c.Name, c.Domain, "Отозван в CA, серийный номер "+c.Serial)
	if err := appdb.UpdateCertStatus(h.db, c.ID, appdb.CertRevoked); err != nil {
		log.Printf("revoke: cert id=%d status is not saved: %v", c.ID, err)
		return "", errors.New("CA его отозвал, но статус в базе не обновился. Нажмите «Отозвать» ещё раз")
	}
	return h.revokedText(c), nil
}

func (h *Handler) DownloadCA(w http.ResponseWriter, r *http.Request) {
	h.serveCAFile(w, r, h.cfg.RootCert, "home-ca-root.crt")
}

func (h *Handler) DownloadIntermediateCA(w http.ResponseWriter, r *http.Request) {
	h.serveCAFile(w, r, h.intermediateCertPath(), "home-ca-intermediate.crt")
}

func (h *Handler) DownloadFullChain(w http.ResponseWriter, r *http.Request) {
	intermediatePath := h.intermediateCertPath()
	intermediate, err := os.ReadFile(intermediatePath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	root, err := os.ReadFile(h.cfg.RootCert)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	var chain bytes.Buffer
	chain.Write(intermediate)
	if len(intermediate) > 0 && intermediate[len(intermediate)-1] != '\n' {
		chain.WriteByte('\n')
	}
	chain.Write(root)

	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", "attachment; filename=home-ca-full-chain.crt")
	http.ServeContent(w, r, "home-ca-full-chain.crt", time.Now(), bytes.NewReader(chain.Bytes()))
}

func (h *Handler) intermediateCertPath() string {
	return filepath.Join(filepath.Dir(h.cfg.RootCert), "intermediate_ca.crt")
}

func (h *Handler) serveCAFile(w http.ResponseWriter, r *http.Request, path, filename string) {
	if _, err := os.Stat(path); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s", filename))
	http.ServeFile(w, r, path)
}

func (h *Handler) DownloadCert(w http.ResponseWriter, r *http.Request) {
	c := h.certFromURL(r)
	if c == nil || c.CertPath == "" {
		http.NotFound(w, r)
		return
	}
	path, err := certFileInDir(h.cfg.CertsDir, c.CertPath)
	if err != nil {
		log.Printf("certificate download refused: id=%d path=%q: %v", c.ID, c.CertPath, err)
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", attachment(sanitizeName(c.Name)+".crt"))
	http.ServeFile(w, r, path)
}

func (h *Handler) DownloadKey(w http.ResponseWriter, r *http.Request) {
	c := h.certFromURL(r)
	if c == nil || c.KeyPath == "" {
		http.NotFound(w, r)
		return
	}
	path, err := certFileInDir(h.cfg.CertsDir, c.KeyPath)
	if err != nil {
		log.Printf("key download refused: id=%d path=%q: %v", c.ID, c.KeyPath, err)
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", attachment(sanitizeName(c.Name)+".key"))
	h.auditSecurity(r, fmt.Sprintf("certificate.key_download id=%d name=%s domain=%s", c.ID, c.Name, c.Domain))
	http.ServeFile(w, r, path)
}

func (h *Handler) ImportGet(w http.ResponseWriter, r *http.Request) {
	h.renderImport(w, r, r.URL.Query().Get("tab"), "")
}

// renderImport показывает страницу импорта, при непустом errText — с ошибкой.
func (h *Handler) renderImport(w http.ResponseWriter, r *http.Request, tab, errText string) {
	data := h.base(w, r, "import")
	data["Unregistered"] = scanExistingCerts(h.cfg.CertsDir, h.db)
	data["ActiveTab"] = tab
	if errText != "" {
		addMsg(data, "err", errText)
	}
	h.render(w, "import", data)
}

func (h *Handler) ImportPost(w http.ResponseWriter, r *http.Request) {
	// Разбираем форму до проверки CSRF: из слишком большой токен не прочитать, и
	// пользователь увидел бы «Ошибка сессии» вместо причины.
	var tooBig *http.MaxBytesError
	if err := r.ParseMultipartForm(4 * maxCertFile); errors.As(err, &tooBig) {
		h.flash(w, r, "err", "Файлы слишком большие")
		http.Redirect(w, r, "/import", http.StatusSeeOther)
		return
	}
	if !h.requireCSRF(w, r, "/import") {
		return
	}
	switch r.FormValue("action") {
	case "upload":
		h.importUpload(w, r)
	case "scan":
		h.importScan(w, r)
	case "manual":
		h.importManual(w, r)
	default:
		http.Redirect(w, r, "/import", http.StatusFound)
	}
}

func (h *Handler) importUpload(w http.ResponseWriter, r *http.Request) {
	name := trimStr(r.FormValue("name"))
	domain := trimStr(r.FormValue("domain"))
	fail := func(text string) { h.renderImport(w, r, "upload", text) }

	certPEM, err := readUpload(r, "cert_file")
	if err != nil {
		fail("Файл сертификата не прочитан: " + err.Error())
		return
	}
	keyPEM, err := readUpload(r, "key_file")
	if err != nil {
		fail("Файл ключа не прочитан: " + err.Error())
		return
	}
	if name == "" || domain == "" || certPEM == nil {
		fail("Заполните имя, домен и загрузите .crt файл")
		return
	}
	// Сначала проверяем, потом пишем: иначе неудачная загрузка портила бы
	// рабочие файлы сертификата с тем же названием.
	cert, err := parsePEMCert(certPEM)
	if err != nil {
		fail("Не удалось прочитать сертификат. Нужен файл в формате PEM")
		return
	}
	if keyPEM != nil {
		if err := keyMatches(cert, keyPEM); err != nil {
			fail("Ключ не подходит: " + err.Error())
			return
		}
	}

	certFilesMu.Lock()
	defer certFilesMu.Unlock()
	certDir, err := h.newCertDir(name)
	if err != nil {
		log.Printf("import: certificate dir for %q: %v", name, err)
		fail("Не удалось создать папку сертификата. Проверьте название")
		return
	}
	certPath := filepath.Join(certDir, "certificate.crt")
	keyPath := ""
	if err := h.pathConflict(certPath, name, domain); err != nil {
		fail("Ошибка: " + err.Error())
		return
	}
	if keyPEM != nil {
		keyPath = filepath.Join(certDir, "private.key")
		err = files.WriteAtomic(keyPath, keyPEM, 0600)
	}
	if err == nil {
		err = files.WriteAtomic(certPath, certPEM, 0644)
	}
	if err != nil {
		log.Printf("import: %v", err)
		fail("Ошибка сохранения файла")
		return
	}
	if h.registerImport(r, certRecord(cert, name, domain, certPath, keyPath), "Загрузка с ПК") != nil {
		fail("Файлы сохранены, но запись в базу не удалась. Попробуйте ещё раз")
		return
	}
	h.flash(w, r, "ok", fmt.Sprintf("Сертификат %s загружен!", name))
	http.Redirect(w, r, "/import?tab=upload", http.StatusFound)
}

func (h *Handler) registerImport(r *http.Request, c *models.Certificate, source string) error {
	if err := appdb.InsertCert(h.db, c); err != nil {
		log.Printf("import: %s is not saved: %v", c.CertPath, err)
		return err
	}
	h.logHistory(r, "import", c.Name, c.Domain, source+", тип: "+c.KeyType)
	return nil
}

func (h *Handler) importScan(w http.ResponseWriter, r *http.Request) {
	certFilesMu.Lock()
	defer certFilesMu.Unlock()
	count, failed := 0, 0
	for _, c := range scanExistingCerts(h.cfg.CertsDir, h.db) {
		if h.registerImport(r, c, "Скан сервера") != nil {
			failed++
		} else {
			count++
		}
	}
	switch {
	case failed > 0:
		h.flash(w, r, "err", fmt.Sprintf("Импортировано: %d, не удалось записать в базу: %d", count, failed))
	case count > 0:
		h.flash(w, r, "ok", fmt.Sprintf("Найдено и импортировано: %d", count))
	default:
		h.flash(w, r, "ok", "Новых сертификатов не найдено")
	}
	http.Redirect(w, r, "/import?tab=scan", http.StatusFound)
}

func (h *Handler) importManual(w http.ResponseWriter, r *http.Request) {
	name := trimStr(r.FormValue("name"))
	domain := trimStr(r.FormValue("domain"))
	certPath := trimStr(r.FormValue("cert_path"))
	keyPath := trimStr(r.FormValue("key_path"))
	fail := func(text string) { h.renderImport(w, r, "manual", text) }
	if name == "" || domain == "" || certPath == "" {
		fail("Заполните все поля")
		return
	}
	// Только файлы из каталога сертификатов: иначе через импорт и скачивание можно
	// прочитать любой файл контейнера, включая ключи CA.
	certPath, err := certFileInDir(h.cfg.CertsDir, serverPath(certPath))
	if err != nil {
		fail("Файл сертификата не найден в каталоге " + h.cfg.CertsDir)
		return
	}
	cert, err := readPEMCert(certPath)
	if err != nil {
		fail("Не удалось прочитать сертификат")
		return
	}
	if keyPath != "" {
		if keyPath, err = certFileInDir(h.cfg.CertsDir, serverPath(keyPath)); err != nil {
			fail("Файл ключа не найден в каталоге " + h.cfg.CertsDir)
			return
		}
		if err := validateKeyPair(cert, keyPath); err != nil {
			fail("Ключ не подходит: " + err.Error())
			return
		}
	}
	certFilesMu.Lock()
	defer certFilesMu.Unlock()
	if h.registerImport(r, certRecord(cert, name, domain, certPath, keyPath), "Путь вручную") != nil {
		fail("Запись в базу не удалась. Попробуйте ещё раз")
		return
	}
	h.flash(w, r, "ok", fmt.Sprintf("Сертификат %s импортирован", name))
	http.Redirect(w, r, "/import?tab=manual", http.StatusFound)
}

func (h *Handler) APIStatus(w http.ResponseWriter, r *http.Request) {
	certs, err := appdb.GetCerts(h.db, appdb.CertActive)
	if err != nil {
		log.Printf("api status: %v", err)
		http.Error(w, "database is unavailable", http.StatusServiceUnavailable)
		return
	}
	type exp struct {
		Name   string `json:"name"`
		Domain string `json:"domain"`
		Days   int    `json:"days"`
	}
	var expiring []exp
	for _, c := range certs {
		if d := daysLeftVal(c.ExpiresAt); d <= 30 {
			expiring = append(expiring, exp{c.Name, c.Domain, d})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"total": len(certs), "expiring_soon": expiring,
	})
}

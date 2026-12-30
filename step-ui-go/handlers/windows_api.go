package handlers

import (
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"step-ui/config"
	appdb "step-ui/db"
	"step-ui/files"
	"step-ui/models"
	"step-ui/security"
)

// Обмен с машинами на Windows.
//
// Первый сертификат машина получает по коду из скачанного скрипта. Сам код по сети не уходит:
// им подписан запрос (HMAC). Дальше запросы подписаны ключом действующего сертификата, а он не
// покидает машину. Каждая подпись включает одноразовый номер, поэтому перехваченный запрос
// повторить нельзя.
const (
	winNonceTTL  = 5 * time.Minute
	winGrace     = 90 * 24 * time.Hour // сколько после истечения машина ещё может продлить сертификат
	winMaxBody   = 64 << 10
	winUsername  = "windows" // от чьего имени записи в истории
	winMinRSA    = 2048
	winMaxRSA    = 4096             // проверка подписи огромным ключом заняла бы процессор надолго
	winPause     = 10 * time.Minute // между продлениями, пока машина не подтвердила прежнее
	winMaxLog    = 300              // знаков текста ошибки в журнале
	winBadCode   = "Код не подходит или его срок вышел. Добавьте машину в список ещё раз и скачайте новый скрипт"
	winBadSign   = "Подпись запроса не подходит к сертификату этой машины"
	winForgotten = "Этой машины нет в списке. Добавьте её в интерфейсе и запустите новый скрипт"
	winDisabled  = "Машина отключена в интерфейсе Step-CA UI"
)

// winID — вид кода и номера машины. Остальное до базы данных не доходит.
var winID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// winRL считает запросы с неверной подписью, чтобы ими не забивали журнал. Подобрать 256-битный
// код нельзя и без него. Верные запросы проходят всегда: за одним адресом может быть много машин.
var winRL = security.NewRateLimiter(30, 5*time.Minute, 15*time.Minute)

// usedNonces помнит номера принятых запросов, пока у них не вышел срок.
type usedNonces struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// use возвращает false, если номер уже был.
func (u *usedNonces) use(nonce string, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for n, until := range u.seen {
		if now.After(until) {
			delete(u.seen, n)
		}
	}
	if _, ok := u.seen[nonce]; ok {
		return false
	}
	if u.seen == nil {
		u.seen = map[string]time.Time{}
	}
	u.seen[nonce] = now.Add(winNonceTTL)
	return true
}

func (h *Handler) nonceMAC(body string) string {
	key := sha256.Sum256([]byte("windows-nonce:" + h.cfg.SecretKey))
	return winMAC(key[:], body)
}

func winMAC(key []byte, text string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(text))
	return hex.EncodeToString(m.Sum(nil))
}

// newNonce выдаёт номер, который не нужно хранить: срок и подпись внутри него.
func (h *Handler) newNonce(now time.Time) string {
	body := strconv.FormatInt(now.Add(winNonceTTL).Unix(), 10) + "." + security.GenerateToken()[:32]
	return body + "." + h.nonceMAC(body)
}

func (h *Handler) nonceOK(nonce string, now time.Time) bool {
	i := strings.LastIndexByte(nonce, '.')
	if i < 0 || !hmac.Equal([]byte(nonce[i+1:]), []byte(h.nonceMAC(nonce[:i]))) {
		return false
	}
	until, _, _ := strings.Cut(nonce, ".")
	unix, err := strconv.ParseInt(until, 10, 64)
	return err == nil && now.Before(time.Unix(unix, 0))
}

// winError — отказ, текст которого увидит администратор машины.
type winError struct {
	status int
	text   string
}

func (e *winError) Error() string { return e.text }

func winFail(status int, format string, args ...any) error {
	return &winError{status, fmt.Sprintf(format, args...)}
}

// winAPI разбирает запрос машины и отвечает ей в JSON.
func winAPI[Req, Resp any](h *Handler, handle func(r *http.Request, req *Req) (*Resp, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		answer := func(status int, v any) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(v)
		}
		refuse := func(status int, text string) { answer(status, map[string]string{"error": text}) }
		req := new(Req)
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, winMaxBody)).Decode(req); err != nil {
			refuse(http.StatusBadRequest, "Запрос не разобран")
			return
		}
		resp, err := handle(r, req)
		var known *winError
		switch {
		case err == nil:
			answer(http.StatusOK, resp)
		case errors.As(err, &known):
			if known.status == http.StatusUnauthorized {
				if winRL.IsBlocked(r.RemoteAddr) {
					refuse(http.StatusTooManyRequests, "Слишком много неверных запросов с этого адреса. Повторите через 15 минут")
					return
				}
				winRL.Register(r.RemoteAddr)
			}
			text := []rune(known.text)
			log.Printf("windows: %s from %s: %q", r.URL.Path, r.RemoteAddr, string(text[:min(len(text), winMaxLog)]))
			refuse(known.status, known.text)
		default:
			log.Printf("windows: %s from %s: %v", r.URL.Path, r.RemoteAddr, err)
			refuse(http.StatusInternalServerError, "Внутренняя ошибка Step-CA UI, подробности в журнале сервера")
		}
	}
}

type (
	winNonceReq struct{}
	winNonce    struct {
		Nonce string `json:"nonce"`
	}
	winEnrollReq struct {
		Code  string `json:"code"`
		Name  string `json:"name"`
		CSR   string `json:"csr"`
		Nonce string `json:"nonce"`
		MAC   string `json:"mac"`
	}
	// winSignedReq — запрос, подписанный ключом сертификата с номером Serial.
	winSignedReq struct {
		Machine string `json:"machine"`
		Serial  string `json:"serial"`
		Nonce   string `json:"nonce"`
		Data    string `json:"data"` // CSR или отчёт
		Sig     string `json:"sig"`
	}
	winCert struct {
		Machine string `json:"machine"`
		Serial  string `json:"serial"`
		Cert    string `json:"cert"`  // base64 DER, пусто в ответе на вопрос об именах
		Chain   string `json:"chain"` // промежуточный CA, base64 DER
		Now     int64  `json:"now"`   // время сервера: машина сверяет часы до того, как потратит код
		winSettings
	}
	winSettings struct {
		Names   []string `json:"names"`
		RDP     bool     `json:"rdp"`
		IISSite string   `json:"iisSite"`
	}
	winReport struct {
		OS    string `json:"os"`
		Error string `json:"error"`
	}
	winOrders struct {
		Renew bool `json:"renew"`
		winSettings
	}
)

func (h *Handler) WindowsNonce(w http.ResponseWriter, r *http.Request) {
	winAPI(h, func(*http.Request, *winNonceReq) (*winNonce, error) {
		return &winNonce{h.newNonce(time.Now())}, nil
	})(w, r)
}

func (h *Handler) WindowsEnroll(w http.ResponseWriter, r *http.Request) { winAPI(h, h.winEnroll)(w, r) }
func (h *Handler) WindowsRenew(w http.ResponseWriter, r *http.Request)  { winAPI(h, h.winRenew)(w, r) }
func (h *Handler) WindowsReport(w http.ResponseWriter, r *http.Request) { winAPI(h, h.winReport)(w, r) }

// winAbandoned: пока запрос ждал очереди, машина перестала ждать ответ. Выпускать для неё
// сертификат уже незачем.
func winAbandoned(r *http.Request) error {
	if r.Context().Err() != nil {
		return winFail(http.StatusServiceUnavailable, "Step-CA UI занят, повторите позже")
	}
	return nil
}

// winMessage — то, что подписывает машина. Вид запроса входит в подпись, чтобы её нельзя было
// перенести на другой.
func winMessage(kind string, parts ...string) string {
	return "step-ca-ui/windows/" + kind + "/1\n" + strings.Join(parts, "\n")
}

func (h *Handler) winEnroll(r *http.Request, req *winEnrollReq) (*winCert, error) {
	now := time.Now()
	if !winID.MatchString(req.Code) {
		return nil, winFail(http.StatusUnauthorized, winBadCode)
	}
	code, err := appdb.GetWinCode(h.db, req.Code)
	if err != nil {
		return nil, err
	}
	if code == nil || !h.nonceOK(req.Nonce, now) {
		return nil, winFail(http.StatusUnauthorized, winBadCode)
	}
	secret, err := hex.DecodeString(code.Secret)
	if err != nil || len(secret) < 16 {
		return nil, fmt.Errorf("code %s has a broken secret", code.ID)
	}
	if !hmac.Equal([]byte(req.MAC), []byte(winMAC(secret, winMessage("enroll", req.Name, req.Nonce, req.CSR)))) {
		return nil, winFail(http.StatusUnauthorized, winBadCode)
	}
	if !h.nonces.use(req.Nonce, now) {
		return nil, winFail(http.StatusConflict, "Запрос уже обработан, повторите")
	}

	certFilesMu.Lock()
	defer certFilesMu.Unlock()
	if err := winAbandoned(r); err != nil {
		return nil, err
	}
	var m *models.WinMachine
	if name := strings.ToLower(req.Name); winNameOK(name) {
		if m, err = appdb.GetWinMachineByName(h.db, name); err != nil {
			return nil, err
		}
	}
	switch {
	case m == nil:
		return nil, winFail(http.StatusForbidden, "Машины %s нет в списке для этого кода. Добавьте её в интерфейсе", req.Name)
	case m.Status == appdb.WinBlocked:
		return nil, winFail(http.StatusForbidden, winDisabled)
	case m.CodeID != code.ID:
		return nil, winFail(http.StatusForbidden, "Для %s этот код уже использован или заменён. Добавьте машину в список ещё раз и скачайте новый скрипт", m.Name)
	}
	if req.CSR == "" { // машина спрашивает, на какие имена просить сертификат
		return &winCert{Machine: m.ID, Now: time.Now().Unix(), winSettings: winSettingsOf(m)}, nil
	}
	csr, err := parseWinCSR(req.CSR, winNames(m))
	if err != nil {
		return nil, winFail(http.StatusBadRequest, "Запрос на сертификат не принят: %s", err)
	}
	keyID := winKeyID(csr.RawSubjectPublicKeyInfo)
	if m.CodeKey != "" {
		// Ответ мог потеряться по дороге: той же машине отдаём тот же сертификат.
		if m.CodeKey != keyID {
			return nil, winFail(http.StatusForbidden, "По этому коду сертификат для %s уже выдан с другим ключом. Если это были не вы, отключите машину в интерфейсе. Иначе добавьте её в список ещё раз", m.Name)
		}
		return h.winAnswer(m, m.NextPEM)
	}
	certPEM, err := h.winIssue(m, csr, keyID, "issue", r.RemoteAddr)
	if err != nil {
		return nil, err
	}
	return h.winAnswer(m, certPEM)
}

// winAuth проверяет подпись машины и возвращает её вместе с сертификатом, которым она подписалась.
// Подпись новым ключом означает, что новый сертификат установлен: дальше машина знает только его.
func (h *Handler) winAuth(r *http.Request, kind string, req *winSignedReq) (*models.WinMachine, *x509.Certificate, error) {
	now := time.Now()
	if err := winAbandoned(r); err != nil {
		return nil, nil, err
	}
	if !winID.MatchString(req.Machine) {
		return nil, nil, winFail(http.StatusUnauthorized, winForgotten)
	}
	m, err := appdb.GetWinMachine(h.db, req.Machine)
	if err != nil {
		return nil, nil, err
	}
	if m == nil {
		return nil, nil, winFail(http.StatusUnauthorized, winForgotten)
	}
	if m.Status == appdb.WinBlocked { // подпись уже не проверить: сертификаты машины забыты
		return nil, nil, winFail(http.StatusForbidden, winDisabled)
	}
	var certPEM string
	switch {
	case req.Serial == "":
	case req.Serial == m.Serial:
		certPEM = m.CertPEM
	case req.Serial == m.NextSerial:
		certPEM = m.NextPEM
	}
	if certPEM == "" || !h.nonceOK(req.Nonce, now) {
		return nil, nil, winFail(http.StatusUnauthorized, winBadSign)
	}
	cert, err := parsePEMCert([]byte(certPEM))
	if err != nil {
		return nil, nil, fmt.Errorf("stored certificate of %s: %w", m.Name, err)
	}
	if !winSignatureOK(cert.PublicKey, winMessage(kind, req.Machine, req.Serial, req.Nonce, req.Data), req.Sig) {
		return nil, nil, winFail(http.StatusUnauthorized, winBadSign)
	}
	if !h.nonces.use(req.Nonce, now) {
		return nil, nil, winFail(http.StatusConflict, "Запрос уже обработан, повторите")
	}
	if now.After(cert.NotAfter.Add(winGrace)) { // раньше — могла быть выключена, ключ всё ещё её
		return nil, nil, winFail(http.StatusForbidden, "Сертификат давно истёк. Добавьте машину в список ещё раз и запустите новый скрипт")
	}
	// Отозвать могли и новый сертификат, который машина не подтвердила: прежний ключ не должен
	// получить вместо него ещё один.
	var stored *models.Certificate
	for _, serial := range slices.Compact([]string{m.NextSerial, req.Serial}) {
		if serial == "" {
			continue
		}
		if stored, err = appdb.GetCertBySerial(h.db, serial); err != nil {
			return nil, nil, err
		}
		if stored != nil && stored.Status == appdb.CertRevoked {
			const text = "Сертификат этой машины отозван. Добавьте её в список ещё раз и запустите новый скрипт"
			if err := appdb.ReportWinMachine(h.db, m.ID, r.RemoteAddr, m.OS, text); err != nil {
				return nil, nil, err
			}
			return nil, nil, winFail(http.StatusForbidden, text)
		}
	}
	if req.Serial == m.NextSerial {
		if err := appdb.ConfirmWinCert(h.db, m.ID, req.Serial, cert.NotAfter); err != nil {
			return nil, nil, err
		}
		m.Status, m.Serial, m.CertPEM = appdb.WinActive, m.NextSerial, m.NextPEM
		if m.CodeKey != "" {
			m.CodeID = ""
		}
		m.NextSerial, m.NextPEM, m.CodeKey = "", "", ""
	}
	// Запись в общем списке могла не сохраниться, а по ней «Отключить» находит прежние сертификаты.
	if stored == nil && m.NextSerial == "" {
		if err := h.saveWinCert(m, cert); err != nil {
			log.Printf("windows: certificate of %s is not in the common list: %v", m.Name, err)
		}
	}
	return m, cert, nil
}

func winSignatureOK(key any, message, sig string) bool {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return false
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return false
	}
	sum := sha256.Sum256([]byte(message))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], raw) == nil
}

func (h *Handler) winRenew(r *http.Request, req *winSignedReq) (*winCert, error) {
	certFilesMu.Lock()
	defer certFilesMu.Unlock()
	m, cert, err := h.winAuth(r, "renew", req)
	if err != nil {
		return nil, err
	}
	if !winRenewDue(m, cert, time.Now()) {
		return nil, winFail(http.StatusConflict, "Продлевать сертификат ещё рано")
	}
	if next, err := parsePEMCert([]byte(m.NextPEM)); err == nil && time.Since(next.NotBefore) < winPause {
		return nil, winFail(http.StatusTooManyRequests, "Новый сертификат этой машине только что выдан. Повторите через 10 минут")
	}
	csr, err := parseWinCSR(req.Data, winNames(m))
	if err != nil {
		return nil, winFail(http.StatusBadRequest, "Запрос на сертификат не принят: %s", err)
	}
	certPEM, err := h.winIssue(m, csr, m.CodeKey, "renew", r.RemoteAddr)
	if err != nil {
		return nil, err
	}
	return h.winAnswer(m, certPEM)
}

// winReport принимает отчёт машины и говорит ей, не пора ли продлить сертификат.
func (h *Handler) winReport(r *http.Request, req *winSignedReq) (*winOrders, error) {
	certFilesMu.Lock()
	defer certFilesMu.Unlock()
	m, cert, err := h.winAuth(r, "report", req)
	if err != nil {
		return nil, err
	}
	var report winReport
	if err := json.Unmarshal([]byte(req.Data), &report); err != nil {
		return nil, winFail(http.StatusBadRequest, "Отчёт не разобран")
	}
	if err := appdb.ReportWinMachine(h.db, m.ID, r.RemoteAddr, report.OS, report.Error); err != nil {
		return nil, err
	}
	return &winOrders{Renew: winRenewDue(m, cert, time.Now()), winSettings: winSettingsOf(m)}, nil
}

// winRenewDue: осталась треть срока или в списке изменились имена машины.
func winRenewDue(m *models.WinMachine, cert *x509.Certificate, now time.Time) bool {
	return cert.NotAfter.Sub(now) < cert.NotAfter.Sub(cert.NotBefore)/3 || !slices.Equal(certNames(cert), sortedNames(winNames(m)))
}

func winSettingsOf(m *models.WinMachine) winSettings {
	return winSettings{Names: winNames(m), RDP: m.RDP, IISSite: m.IISSite}
}

func (h *Handler) winAnswer(m *models.WinMachine, certPEM string) (*winCert, error) {
	cert, err := parsePEMCert([]byte(certPEM))
	if err != nil {
		return nil, err
	}
	intermediate, err := readPEMCert(h.intermediateCertPath())
	if err != nil {
		return nil, err
	}
	return &winCert{
		Machine: m.ID, winSettings: winSettingsOf(m),
		Serial: cert.SerialNumber.String(),
		Cert:   base64.StdEncoding.EncodeToString(cert.Raw),
		Chain:  base64.StdEncoding.EncodeToString(intermediate.Raw),
	}, nil
}

func winKeyID(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

// winNames — имена для сертификата: полное, короткое и заданные администратором. Короткое нужно,
// потому что к машинам в сети часто подключаются по нему.
func winNames(m *models.WinMachine) []string {
	names := []string{m.Name}
	if short, _, ok := strings.Cut(m.Name, "."); ok {
		names = append(names, short)
	}
	for _, n := range strings.Fields(m.ExtraNames) {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

func sortedNames(names []string) []string {
	names = slices.Clone(names)
	slices.Sort(names)
	return names
}

func certNames(cert *x509.Certificate) []string {
	return sortedNames(append(ipStrings(cert.IPAddresses), cert.DNSNames...))
}

// parseWinCSR принимает запрос, только если в нём ровно те имена, что есть в списке: CA возьмёт
// их из запроса.
func parseWinCSR(encoded string, names []string) (*x509.CertificateRequest, error) {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("он не в формате base64")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, errors.New("он не разбирается")
	}
	if key, ok := csr.PublicKey.(*rsa.PublicKey); !ok || key.N.BitLen() < winMinRSA || key.N.BitLen() > winMaxRSA {
		return nil, fmt.Errorf("нужен ключ RSA от %d до %d бит", winMinRSA, winMaxRSA)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, errors.New("его подпись неверна")
	}
	got := sortedNames(append(ipStrings(csr.IPAddresses), csr.DNSNames...))
	if csr.Subject.CommonName != names[0] || len(csr.Subject.Names) != 1 || len(csr.EmailAddresses)+len(csr.URIs) > 0 || !slices.Equal(got, sortedNames(names)) {
		return nil, fmt.Errorf("имена в нём (%s) не совпадают со списком (%s)", strings.Join(got, ", "), strings.Join(names, ", "))
	}
	return csr, nil
}

// winIssue выпускает сертификат по запросу машины и запоминает его как ещё не установленный.
func (h *Handler) winIssue(m *models.WinMachine, csr *x509.CertificateRequest, codeKey, action, ip string) (string, error) {
	intermediate, err := readPEMCert(h.intermediateCertPath())
	if err != nil {
		return "", err
	}
	// Сертификат, который переживёт свой CA, перестал бы работать раньше срока.
	hours := min(m.CertHours, int(time.Until(intermediate.NotAfter).Hours()))
	chain, err := signCSR(csr, fmt.Sprintf("%dh", hours), h.cfg)
	if err != nil {
		h.notifyAsync("", "certificate."+action+"_failed", "error", "Certificate "+action+" failed",
			fmt.Sprintf("Не удалось выпустить сертификат для машины %s: %s", m.Name, err), map[string]string{"name": m.Name, "domain": m.Name})
		log.Printf("windows: certificate for %s: %v", m.Name, err)
		return "", winFail(http.StatusBadGateway, "CA не выпустил сертификат. Подробности в журнале сервера")
	}
	cert, err := parsePEMCert(chain)
	if err != nil {
		return "", err
	}
	if !publicKeysEqual(cert.PublicKey, csr.PublicKey) || !slices.Equal(certNames(cert), sortedNames(winNames(m))) {
		return "", fmt.Errorf("CA returned a certificate that does not match the request of %s", m.Name)
	}
	certPEM := string(certToPEM(cert))
	// Сначала запоминаем: без этой записи машина не сможет подписаться новым ключом.
	if err := appdb.SetWinNext(h.db, m.ID, cert.SerialNumber.String(), certPEM, codeKey, m.CodeID); err != nil {
		return "", err
	}
	// Прежний сертификат, о котором машина не сообщила, никому не нужен, а кто его получил, неизвестно.
	if m.NextSerial != "" {
		if err := h.revokeWinCert(m.Name, m.NextSerial, "Заменён, машина его не установила"); err != nil {
			log.Printf("windows: unused certificate of %s serial=%s is not revoked: %v", m.Name, m.NextSerial, err)
		}
	}
	// Общий список сертификатов — для людей. Из-за сбоя в нём машину без сертификата не оставляем.
	h.restoreWinCert(m)
	if err := h.saveWinCert(m, cert); err != nil {
		log.Printf("windows: certificate of %s is not in the common list: %v", m.Name, err)
	}
	if err := appdb.InsertHistory(h.db, action, m.Name, m.Name, "Машина с Windows, адрес "+ip, winUsername, ""); err != nil {
		log.Printf("windows: history of %s: %v", m.Name, err)
	}
	return certPEM, nil
}

// restoreWinCert возвращает в общий список действующий сертификат машины, если его запись не
// сохранилась. Когда машина перейдёт на новый, прежний «Отключить» найдёт только по ней.
func (h *Handler) restoreWinCert(m *models.WinMachine) {
	if m.Serial == "" {
		return
	}
	stored, err := appdb.GetCertBySerial(h.db, m.Serial)
	if err == nil && stored == nil {
		var cert *x509.Certificate
		if cert, err = parsePEMCert([]byte(m.CertPEM)); err == nil {
			err = h.saveWinCert(m, cert)
		}
	}
	if err != nil {
		log.Printf("windows: installed certificate of %s is not in the common list: %v", m.Name, err)
	}
}

func winCertDir(name string) string { return "windows_" + name }

// winCertPath — где лежит сертификат машины. По этому пути в базе находятся и все прежние.
func (h *Handler) winCertPath(name string) string {
	return filepath.Join(h.cfg.CertsDir, sanitizeName(winCertDir(name)), "certificate.crt")
}

func certToPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func (h *Handler) saveWinCert(m *models.WinMachine, cert *x509.Certificate) error {
	intermediate, err := readPEMCert(h.intermediateCertPath())
	if err != nil {
		return err
	}
	if _, err := h.newCertDir(winCertDir(m.Name)); err != nil {
		return err
	}
	path := h.winCertPath(m.Name)
	// Здесь может лежать только сертификат этой же машины. Название у него бывает другим: его
	// даёт «Сканировать сервер» по имени папки. А файл с ключом выпустили вручную, он чужой.
	old, err := appdb.GetActiveCertByPath(h.db, path)
	if err != nil {
		return err
	}
	if old != nil && (old.KeyPath != "" || old.Domain != m.Name) {
		return fmt.Errorf("папка %s занята сертификатом %s", filepath.Dir(path), old.Name)
	}
	if err := files.WriteAtomic(path, append(certToPEM(cert), certToPEM(intermediate)...), 0o644); err != nil {
		return err
	}
	return appdb.InsertCert(h.db, certRecord(cert, m.Name, m.Name, path, ""))
}

// revokeWinCert отзывает сертификат машины и отмечает это в общем списке и в истории.
func (h *Handler) revokeWinCert(name, serial, why string) error {
	if err := revokeSerial(serial, h.cfg); err != nil {
		return err
	}
	c, err := appdb.GetCertBySerial(h.db, serial)
	if err == nil && c != nil {
		err = appdb.UpdateCertStatus(h.db, c.ID, appdb.CertRevoked)
	}
	if err == nil {
		err = appdb.InsertHistory(h.db, "revoke", name, name, why+", серийный номер "+serial, winUsername, "")
	}
	if err != nil {
		log.Printf("windows: revocation of serial=%s is not recorded: %v", serial, err)
	}
	return nil
}

// signCSR выпускает сертификат по готовому запросу: закрытого ключа здесь нет.
func signCSR(csr *x509.CertificateRequest, duration string, cfg *config.Config) ([]byte, error) {
	dir, err := os.MkdirTemp("", "csr-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	in, out := filepath.Join(dir, "request.csr"), filepath.Join(dir, "certificate.crt")
	raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
	if err := os.WriteFile(in, raw, 0o600); err != nil {
		return nil, err
	}
	if _, err := runStep(stepIssueTimeout, "ca", "sign",
		"--ca-url", cfg.CAURL,
		"--root", cfg.RootCert,
		"--provisioner", cfg.Provisioner,
		"--provisioner-password-file", cfg.PasswordFile,
		"--not-after", duration,
		"--force",
		in, out); err != nil {
		return nil, err
	}
	return os.ReadFile(out)
}

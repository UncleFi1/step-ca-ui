package handlers

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"image/png"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	appdb "step-ui/db"
	mw "step-ui/middleware"
	"step-ui/models"
	"step-ui/security"
)

const (
	totpIssuer        = "Step-CA UI"
	totpPendingTTL    = 5 * time.Minute
	totpPeriod        = 30 // секунд
	recoveryCodeCount = 8
)

// ─── Проверка кодов ───────────────────────────────────────────────────────────

// Что не так с кодом. Пустая строка — код подошёл.
const (
	codeWrong     = "Неверный код 2FA"
	codeUsed      = "Этот код уже использован, дождитесь следующего"
	codesBlocked  = "Слишком много неудачных попыток, подождите 15 минут"
	recoveryWrong = "Неверный резервный код"
)

// codeTries считает по пользователю неверные коды и неверный текущий пароль. Счётчика входов
// по адресу мало: зная пароль, код можно подбирать с разных адресов.
var codeTries = security.NewRateLimiter(security.LimitCount, security.LimitWindow, security.BlockTime)

// passwordTurn — очередь проверок пароля у каждого пользователя (номер → *sync.Mutex). Хэш
// сверяется долго, и без очереди сотня одновременных запросов прошла бы мимо счётчика.
var passwordTurn sync.Map

// usedCodes помнит для каждого секрета период последнего принятого кода.
type usedCodes struct {
	mu   sync.Mutex
	last map[string]int64
}

// checkCode принимает код из приложения. Принятый код и все более ранние второй раз
// не подойдут, иначе подсмотренный код действовал бы ещё до полутора минут.
func (h *Handler) checkCode(userID int, secret, code string) string {
	who := strconv.Itoa(userID)
	h.codes.mu.Lock()
	defer h.codes.mu.Unlock()
	if codeTries.IsBlocked(who) {
		return codesBlocked
	}
	period, ok := codePeriod(secret, code, time.Now())
	if !ok {
		codeTries.Register(who)
		return codeWrong
	}
	if period <= h.codes.last[secret] {
		return codeUsed
	}
	if h.codes.last == nil {
		h.codes.last = map[string]int64{}
	}
	h.codes.last[secret] = period
	codeTries.Clear(who)
	return ""
}

// codePeriod находит период, к которому относится код. Часы телефона и сервера могут
// расходиться, поэтому подходят и соседние.
func codePeriod(secret, code string, now time.Time) (int64, bool) {
	if secret == "" {
		return 0, false
	}
	code = strings.ReplaceAll(code, " ", "")
	for _, shift := range []time.Duration{0, -totpPeriod, totpPeriod} {
		at := now.Add(shift * time.Second)
		ok, err := totp.ValidateCustom(code, secret, at, totp.ValidateOpts{
			Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
		if err == nil && ok {
			return at.Unix() / totpPeriod, true
		}
	}
	return 0, false
}

// checkSecondFactor принимает и код из приложения, и резервный: они разной длины.
func (h *Handler) checkSecondFactor(u *models.User, value string) (problem string, recovery bool) {
	value = strings.TrimSpace(value)
	if len(value) < 10 {
		return h.checkCode(u.ID, u.TOTPSecret, value), false
	}
	who := strconv.Itoa(u.ID)
	if codeTries.IsBlocked(who) {
		return codesBlocked, true
	}
	if !h.verifyRecoveryCode(u.ID, value) {
		codeTries.Register(who)
		return recoveryWrong, true
	}
	codeTries.Clear(who)
	return "", true
}

func (h *Handler) verifyRecoveryCode(userID int, code string) bool {
	code = strings.ToUpper(code)
	hashes, err := appdb.GetUnusedRecoveryCodes(h.db, userID)
	if err != nil {
		log.Printf("recovery code: uid=%d: %v", userID, err)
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

// newRecoveryCodes заменяет резервные коды. Сами коды видит только пользователь.
func (h *Handler) newRecoveryCodes(userID int) ([]string, error) {
	codes := make([]string, recoveryCodeCount)
	hashes := make([]string, recoveryCodeCount)
	for i := range codes {
		raw := make([]byte, 9)
		if _, err := rand.Read(raw); err != nil {
			panic("random generator failed: " + err.Error())
		}
		s := strings.ToUpper(hex.EncodeToString(raw))
		codes[i] = fmt.Sprintf("%s-%s-%s", s[:6], s[6:12], s[12:])
		hashes[i] = security.HashPassword(codes[i])
	}
	return codes, appdb.ReplaceRecoveryCodes(h.db, userID, hashes)
}

// ─── Страница /profile/2fa ────────────────────────────────────────────────────

// userFor2FA возвращает вошедшего пользователя. nil — ответ уже отправлен.
func (h *Handler) userFor2FA(w http.ResponseWriter, r *http.Request) *models.User {
	if r.Method == http.MethodPost && !h.requireCSRF(w, r, mw.TwoFAPath) {
		return nil
	}
	u, err := appdb.GetUserByID(h.db, h.sessionInfo(r).UserID)
	if err != nil {
		log.Printf("2FA: %v", err)
		http.Error(w, "503 Service Unavailable", http.StatusServiceUnavailable)
		return nil
	}
	return u
}

func (h *Handler) back2FA(w http.ResponseWriter, r *http.Request, kind, text string) {
	h.flash(w, r, kind, text)
	http.Redirect(w, r, mw.TwoFAPath, http.StatusSeeOther)
}

// show2FA показывает страницу. recoveryCodes — только что созданные, увидеть их можно один раз.
func (h *Handler) show2FA(w http.ResponseWriter, r *http.Request, u *models.User, recoveryCodes []string) {
	w.Header().Set("Cache-Control", "no-store")
	data := h.base(w, r, "profile")
	data["U"] = u
	data["RecoveryCodes"] = recoveryCodes
	if target, err := loadTerminalTarget(); err == nil {
		data["TerminalReady"] = terminalProblem(u, target) == ""
	}
	if u.TOTPEnabled {
		left, err := appdb.GetUnusedRecoveryCodes(h.db, u.ID)
		h.showDBError(data, err)
		data["RecoveryLeft"], data["RecoveryTotal"] = len(left), recoveryCodeCount
	}
	h.render(w, "profile_2fa", data)
}

func (h *Handler) Profile2FAGet(w http.ResponseWriter, r *http.Request) {
	if u := h.userFor2FA(w, r); u != nil {
		h.show2FA(w, r, u, nil)
	}
}

func (h *Handler) Profile2FAStart(w http.ResponseWriter, r *http.Request) {
	u := h.userFor2FA(w, r)
	if u == nil {
		return
	}
	if u.TOTPEnabled {
		h.back2FA(w, r, "err", "2FA уже включена")
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: totpIssuer, AccountName: u.Username})
	if err == nil {
		err = appdb.UpdateUserTOTPPending(h.db, u.ID, key.Secret())
	}
	if err != nil {
		log.Printf("2FA start: uid=%d: %v", u.ID, err)
		h.back2FA(w, r, "err", "Не удалось начать настройку 2FA")
		return
	}
	http.Redirect(w, r, mw.TwoFAPath, http.StatusSeeOther)
}

func (h *Handler) Profile2FAQR(w http.ResponseWriter, r *http.Request) {
	u := h.userFor2FA(w, r)
	if u == nil {
		return
	}
	if u.TOTPPendingSecret == "" || u.TOTPEnabled {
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
	w.Header().Set("Cache-Control", "no-store")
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
	u := h.userFor2FA(w, r)
	if u == nil {
		return
	}
	if u.TOTPPendingSecret == "" || u.TOTPEnabled {
		h.back2FA(w, r, "err", "Нет начатой настройки 2FA")
		return
	}
	// Пароль нужен и здесь: после настройки 2FA администратору открывается терминал сервера,
	// и чужой открытой сессии для этого не должно хватать.
	problem := h.checkOwnPassword(r, u)
	if problem == "" {
		problem = h.checkCode(u.ID, u.TOTPPendingSecret, r.FormValue("totp_code"))
	}
	if problem != "" {
		_ = appdb.LogAuth(h.db, u.Username, r.RemoteAddr, false, "2FA settings: "+problem)
		h.back2FA(w, r, "err", problem)
		return
	}
	// Сначала коды, потом 2FA: иначе при сбое пользователь остался бы с включённой
	// 2FA, но без резервных кодов.
	recoveryCodes, err := h.newRecoveryCodes(u.ID)
	if err == nil {
		err = appdb.EnableUserTOTP(h.db, u.ID, u.TOTPPendingSecret)
	}
	if err != nil {
		log.Printf("2FA enable: uid=%d: %v", u.ID, err)
		h.back2FA(w, r, "err", "Не удалось включить 2FA")
		return
	}
	u.TOTPEnabled, u.MustEnable2FA = true, false
	u.TOTPSecret, u.TOTPPendingSecret = u.TOTPPendingSecret, ""
	h.sess(r).Values[mw.PasswordKey] = mw.SessionMark(u) // остальные сессии закроются
	_ = appdb.LogAuth(h.db, u.Username, r.RemoteAddr, true, "2FA enabled")
	h.show2FA(w, r, u, recoveryCodes)
}

// checkOwnPassword сверяет текущий пароль. Пустая строка — подошёл.
func (h *Handler) checkOwnPassword(r *http.Request, u *models.User) string {
	turn, _ := passwordTurn.LoadOrStore(u.ID, new(sync.Mutex))
	turn.(*sync.Mutex).Lock()
	defer turn.(*sync.Mutex).Unlock()
	who := strconv.Itoa(u.ID)
	if codeTries.IsBlocked(who) {
		return codesBlocked
	}
	if !security.VerifyPassword(r.FormValue("current_password"), u.PasswordHash) {
		codeTries.Register(who)
		return "Неверный текущий пароль"
	}
	return ""
}

// confirmOwner требует пароль и второй фактор, чтобы чужая открытая сессия не могла
// снять защиту. Подходит и резервный код: телефона может уже не быть.
func (h *Handler) confirmOwner(w http.ResponseWriter, r *http.Request, u *models.User) bool {
	if !u.TOTPEnabled {
		h.back2FA(w, r, "err", "2FA не включена")
		return false
	}
	problem := h.checkOwnPassword(r, u)
	if problem == "" {
		problem, _ = h.checkSecondFactor(u, r.FormValue("code"))
	}
	if problem != "" {
		_ = appdb.LogAuth(h.db, u.Username, r.RemoteAddr, false, "2FA settings: "+problem)
		h.back2FA(w, r, "err", problem)
	}
	return problem == ""
}

func (h *Handler) Profile2FARecovery(w http.ResponseWriter, r *http.Request) {
	u := h.userFor2FA(w, r)
	if u == nil || !h.confirmOwner(w, r, u) {
		return
	}
	codes, err := h.newRecoveryCodes(u.ID)
	if err != nil {
		log.Printf("2FA recovery codes: uid=%d: %v", u.ID, err)
		h.back2FA(w, r, "err", "Не удалось создать коды, прежние действуют")
		return
	}
	_ = appdb.LogAuth(h.db, u.Username, r.RemoteAddr, true, "2FA new recovery codes")
	h.show2FA(w, r, u, codes)
}

func (h *Handler) Profile2FADisable(w http.ResponseWriter, r *http.Request) {
	u := h.userFor2FA(w, r)
	if u == nil || !h.confirmOwner(w, r, u) {
		return
	}
	if err := appdb.DisableUserTOTP(h.db, u.ID); err != nil {
		log.Printf("2FA disable: uid=%d: %v", u.ID, err)
		h.back2FA(w, r, "err", "Не удалось отключить 2FA")
		return
	}
	u.TOTPSecret = ""
	h.sess(r).Values[mw.PasswordKey] = mw.SessionMark(u)
	_ = appdb.LogAuth(h.db, u.Username, r.RemoteAddr, true, "2FA disabled")
	h.back2FA(w, r, "ok", "2FA отключена")
}

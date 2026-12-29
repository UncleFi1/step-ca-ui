package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

// ─── Password ─────────────────────────────────────────────────────────────────

// MaxPasswordBytes — предел bcrypt. Более длинный пароль HashPassword не примет.
const MaxPasswordBytes = 72

func HashPassword(pw string) string {
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		panic("bcrypt password hash failed: " + err.Error())
	}
	return string(hash)
}

func legacySHA256(pw string) string {
	h := sha256.Sum256([]byte(pw))
	return hex.EncodeToString(h[:])
}

func isLegacySHA256Hash(hash string) bool {
	if len(hash) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}

func VerifyPassword(pw, hash string) bool {
	if strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
	}
	if isLegacySHA256Hash(hash) {
		expected := legacySHA256(pw)
		return subtle.ConstantTimeCompare([]byte(expected), []byte(hash)) == 1
	}
	return false
}

// absentUserHash — хеш случайной строки, под него не подходит ни один пароль.
var absentUserHash = sync.OnceValue(func() string { return HashPassword(GenerateToken()) })

// VerifyAbsentUser тратит на проверку столько же времени, сколько настоящая.
// Иначе по скорости ответа видно, какие логины существуют.
func VerifyAbsentUser(pw string) {
	VerifyPassword(pw, absentUserHash())
}

// PasswordFingerprint — отпечаток пароля для сессии. После смены пароля он
// другой, и сессии, открытые со старым, перестают действовать.
func PasswordFingerprint(hash string) string {
	sum := sha256.Sum256([]byte("session:" + hash))
	return hex.EncodeToString(sum[:8])
}

func NeedsPasswordRehash(hash string) bool {
	if isLegacySHA256Hash(hash) {
		return true
	}
	cost, err := bcrypt.Cost([]byte(hash))
	return err != nil || cost < bcrypt.DefaultCost
}

// MinPasswordLength — в символах, не в байтах.
const MinPasswordLength = 12

// commonPasswords — слова, к которым обычно приписывают цифры и знак ради правил.
var commonPasswords = map[string]bool{
	"password": true, "passwd": true, "qwerty": true, "qwertyuiop": true, "qazwsx": true, "admin": true,
	"administrator": true, "root": true, "user": true, "test": true, "welcome": true, "letmein": true,
	"changeme": true, "secret": true, "stepca": true, "пароль": true, "йцукен": true, "админ": true,
}

var lookalikes = strings.NewReplacer("@", "a", "0", "o", "$", "s", "3", "e", "1", "i")

// ValidatePassword проверяет сложность нового пароля для пользователя login.
func ValidatePassword(pw, login string) (bool, string) {
	if utf8.RuneCountInString(pw) < MinPasswordLength {
		return false, fmt.Sprintf("Пароль короче %d символов", MinPasswordLength)
	}
	if len(pw) > MaxPasswordBytes {
		return false, fmt.Sprintf("Максимум %d байта (русская буква занимает два)", MaxPasswordBytes)
	}
	var upper, lower, digit, special bool
	different := map[rune]bool{}
	for _, c := range pw {
		different[c] = true
		switch {
		case unicode.IsUpper(c):
			upper = true
		case unicode.IsLower(c):
			lower = true
		case unicode.IsDigit(c):
			digit = true
		case unicode.IsPunct(c) || unicode.IsSymbol(c) || c == ' ':
			special = true
		}
	}
	var missing []string
	for _, rule := range []struct {
		ok   bool
		text string
	}{{upper, "заглавную букву"}, {lower, "строчную букву"}, {digit, "цифру"}, {special, "спецсимвол"}} {
		if !rule.ok {
			missing = append(missing, rule.text)
		}
	}
	if missing != nil {
		return false, "Добавьте в пароль: " + strings.Join(missing, ", ")
	}
	if len(different) < 6 {
		return false, "В пароле слишком много повторов"
	}
	small := strings.ToLower(pw)
	if utf8.RuneCountInString(login) >= 3 && strings.Contains(small, strings.ToLower(login)) {
		return false, "Пароль не должен содержать логин"
	}
	word := strings.TrimFunc(small, func(c rune) bool { return !unicode.IsLetter(c) })
	if commonPasswords[lookalikes.Replace(word)] {
		return false, "Такой пароль легко угадать, придумайте другой"
	}
	return true, ""
}

// ─── CSRF token ───────────────────────────────────────────────────────────────

func GenerateToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("random generator failed: " + err.Error()) // токен из нулей хуже отказа
	}
	return hex.EncodeToString(b)
}

// ─── Rate Limiting ────────────────────────────────────────────────────────────

const (
	LimitCount  = 5
	LimitWindow = 5 * time.Minute
	BlockTime   = 15 * time.Minute
)

// RateLimiter блокирует адрес на blockFor, если за window он набрал limit попыток.
type RateLimiter struct {
	limit    int
	window   time.Duration
	blockFor time.Duration

	mu       sync.Mutex
	attempts map[string][]attempt
	blocked  map[string]time.Time // адрес → до какого времени
	swept    time.Time
	now      func() time.Time
}

type attempt struct {
	at   time.Time
	user int // чей пароль не подошёл, 0 — неизвестно
}

func NewRateLimiter(limit int, window, blockFor time.Duration) *RateLimiter {
	return &RateLimiter{
		limit: limit, window: window, blockFor: blockFor,
		attempts: make(map[string][]attempt),
		blocked:  make(map[string]time.Time),
		now:      time.Now,
	}
}

// RL считает неудачные входы.
var RL = NewRateLimiter(LimitCount, LimitWindow, BlockTime)

// clean забывает устаревшие попытки и истёкшую блокировку адреса.
func (r *RateLimiter) clean(ip string) {
	now := r.now()
	if until, ok := r.blocked[ip]; ok && !now.Before(until) {
		delete(r.blocked, ip)
		delete(r.attempts, ip)
	}
	var v []attempt
	for _, a := range r.attempts[ip] {
		if now.Sub(a.at) < r.window {
			v = append(v, a)
		}
	}
	if v == nil {
		delete(r.attempts, ip)
		return
	}
	r.attempts[ip] = v
}

// sweep время от времени чистит все адреса, чтобы память не росла бесконечно.
func (r *RateLimiter) sweep() {
	if now := r.now(); now.Sub(r.swept) >= r.window {
		r.swept = now
		for ip := range r.attempts {
			r.clean(ip)
		}
		for ip := range r.blocked {
			r.clean(ip)
		}
	}
}

func (r *RateLimiter) IsBlocked(ip string) bool {
	if ip == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clean(ip)
	_, ok := r.blocked[ip]
	return ok
}

func (r *RateLimiter) Register(ip string) { r.RegisterFor(ip, 0) }

func (r *RateLimiter) RegisterFor(ip string, user int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sweep()
	r.clean(ip)
	r.attempts[ip] = append(r.attempts[ip], attempt{at: r.now(), user: user})
	if len(r.attempts[ip]) >= r.limit {
		if _, ok := r.blocked[ip]; !ok {
			r.blocked[ip] = r.now().Add(r.blockFor)
		}
	}
}

func (r *RateLimiter) Clear(ip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.attempts, ip)
	delete(r.blocked, ip)
}

// Forget забывает попытки только этого пользователя: он вошёл, а до этого ошибался в своём
// пароле. Иначе, входя в свою учётную запись, можно было бы без конца подбирать чужой пароль.
func (r *RateLimiter) Forget(ip string, user int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.attempts[ip] = slices.DeleteFunc(r.attempts[ip], func(a attempt) bool { return a.user == user })
	r.clean(ip)
}

func (r *RateLimiter) Left(ip string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clean(ip)
	if _, ok := r.blocked[ip]; ok {
		return 0
	}
	return max(0, r.limit-len(r.attempts[ip]))
}

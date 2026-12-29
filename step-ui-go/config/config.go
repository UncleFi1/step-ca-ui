package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	DatabaseURL   string
	CAURL         string
	RootCert      string
	Provisioner   string
	PasswordFile  string
	StepCAImage   string
	SecretKey     string
	SessionSecure bool
	EnableHSTS    bool
	// IP и подсети reverse proxy, чьим X-Forwarded-For / X-Real-IP можно верить.
	TrustedProxies string
	// Адрес, по которому пользователи открывают UI, без "/" в конце. Из него
	// собираются ссылки в письмах.
	PublicURL string
	// Спрашивать ли GitHub о новых версиях и в каком репозитории.
	UpdateCheck bool
	UpdateRepo  string
	Port        int
	CertsDir    string
	UploadDir   string
	SSLCert     string
	SSLKey      string
}

func Load() *Config {
	port, _ := strconv.Atoi(getEnv("PORT", "8443"))
	return &Config{
		DatabaseURL:    getEnv("DATABASE_URL", "postgres://stepui:stepui@postgres:5432/stepui?sslmode=disable"),
		CAURL:          getEnv("CA_URL", "https://step-ca:9443"),
		RootCert:       getEnv("ROOT_CERT", "/home/step/certs/root_ca.crt"),
		Provisioner:    getEnv("PROVISIONER", "admin"),
		PasswordFile:   getEnv("PASSWORD_FILE", "/opt/step-ui/data/provisioner_password"),
		StepCAImage:    getEnv("STEP_CA_IMAGE", "smallstep/step-ca:0.30.2"),
		SecretKey:      getEnv("SECRET_KEY", ""),
		SessionSecure:  getEnvBool("SESSION_SECURE", true),
		EnableHSTS:     getEnvBool("ENABLE_HSTS", false),
		TrustedProxies: getEnv("TRUSTED_PROXIES", ""),
		PublicURL:      publicURL(os.Getenv("PUBLIC_URL"), os.Getenv("HOST_IP"), os.Getenv("UI_HTTPS_PORT")),
		UpdateCheck:    getEnvBool("UPDATE_CHECK", true),
		UpdateRepo:     getEnv("UPDATE_REPO", "UncleFi1/step-ca-ui"),
		Port:           port,
		CertsDir:       "/opt/step-ui/certs",
		UploadDir:      "/opt/step-ui/uploads",
		SSLCert:        "/opt/step-ui/ssl/server.crt",
		SSLKey:         "/opt/step-ui/ssl/server.key",
	}
}

// publicURL берёт адрес из PUBLIC_URL, а если он не задан, собирает из HOST_IP.
func publicURL(public, host, port string) string {
	if public = strings.TrimRight(strings.TrimSpace(public), "/"); public != "" {
		return public
	}
	if host == "" {
		return ""
	}
	if port == "" || port == "443" {
		return "https://" + host
	}
	return "https://" + host + ":" + port
}

// Значения из примеров опубликованы вместе с проектом. С ними любой может
// подписать себе сессию администратора.
var publishedSecrets = map[string]bool{
	"":                                 true,
	"change-me-in-production-32chars!": true,
	"change-me-to-a-long-random-string-at-least-32-chars": true,
}

// publishedDBPasswords — значения из файлов проекта, их знает любой.
var publishedDBPasswords = map[string]bool{
	"": true, "stepui": true, "stepui_secret": true, "change-me-min-8-chars": true,
}

// DefaultDBPassword сообщает, что база открывается паролем из примеров.
func (c *Config) DefaultDBPassword() bool {
	u, err := url.Parse(c.DatabaseURL)
	if err != nil {
		return false
	}
	password, _ := u.User.Password()
	return publishedDBPasswords[password]
}

// EnsureSecretKey заменяет пустой или опубликованный SECRET_KEY случайным и
// хранит его в dir, чтобы сессии переживали перезапуск. Возвращает true, если
// ключ пришлось заменить.
func (c *Config) EnsureSecretKey(dir string) (bool, error) {
	if !publishedSecrets[c.SecretKey] {
		return false, nil
	}
	path := filepath.Join(dir, "session_key")
	if raw, err := os.ReadFile(path); err == nil && len(raw) >= 64 {
		c.SecretKey = string(raw)
		return true, nil
	} else if err != nil && !os.IsNotExist(err) {
		return true, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return true, err
	}
	c.SecretKey = hex.EncodeToString(key)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return true, err
	}
	if err := os.WriteFile(path, []byte(c.SecretKey), 0o600); err != nil {
		return true, fmt.Errorf("session key is not saved: %w", err)
	}
	return true, nil
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getEnvBool(key string, def bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

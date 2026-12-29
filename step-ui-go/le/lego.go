package le

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/registration"
	"step-ui/files"
)

const (
	LEDirectory    = "/opt/step-ui/le-certs"
	LEAccountFile  = "/opt/step-ui/le-certs/account.json"
	LEKeyFile      = "/opt/step-ui/le-certs/account.key"
	LEProductionCA = "https://acme-v02.api.letsencrypt.org/directory"
	LEStagingCA    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// LEUser реализует интерфейс registration.User
type LEUser struct {
	Email        string
	Registration *registration.Resource
	key          crypto.PrivateKey
}

func (u *LEUser) GetEmail() string                        { return u.Email }
func (u *LEUser) GetRegistration() *registration.Resource { return u.Registration }
func (u *LEUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// LEConfig конфигурация для выпуска
type LEConfig struct {
	Email    string
	Domain   string
	Provider string // http01, cloudflare
	CFToken  string
	Staging  bool
}

// Providers — способы проверки домена, которые действительно работают.
var Providers = map[string]bool{"http01": true, "cloudflare": true}

var domainRe = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$`)

// CheckDomain приводит домен к обычному виду. Домен становится именем папки,
// поэтому "/" и ".." здесь недопустимы.
func CheckDomain(domain, provider string) (string, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if len(domain) > 253 || !domainRe.MatchString(domain) {
		return "", errors.New("нужен домен вида example.com, кириллический домен запишите в виде xn--")
	}
	if !Providers[provider] {
		return "", fmt.Errorf("способ проверки %q не поддерживается", provider)
	}
	if strings.HasPrefix(domain, "*.") && provider == "http01" {
		return "", errors.New("для домена со звёздочкой нужна проверка через DNS")
	}
	return domain, nil
}

// issueMu — выпуск идёт по одному: проверка HTTP-01 занимает порт 80, а файл
// аккаунта общий.
var issueMu sync.Mutex

// LEResult результат выпуска
type LEResult struct {
	CertPath  string
	KeyPath   string
	IssuedAt  *time.Time
	ExpiresAt *time.Time
}

// IssueCert выпускает сертификат Let's Encrypt
func IssueCert(cfg LEConfig) (*LEResult, error) {
	domain, err := CheckDomain(cfg.Domain, cfg.Provider)
	if err != nil {
		return nil, err
	}
	issueMu.Lock()
	defer issueMu.Unlock()

	certDir := filepath.Join(LEDirectory, domain)
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return nil, err
	}

	// Загружаем или создаём ключ аккаунта
	privateKey, err := loadOrCreateKey(LEKeyFile)
	if err != nil {
		return nil, fmt.Errorf("ключ аккаунта: %w", err)
	}

	user := &LEUser{Email: cfg.Email, key: privateKey}

	// Загружаем регистрацию если есть
	reg, err := loadRegistration(LEAccountFile)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("файл аккаунта %s: %w", LEAccountFile, err)
	}
	user.Registration = reg

	// Выбираем CA
	caURL := LEProductionCA
	if cfg.Staging {
		caURL = LEStagingCA
	}

	// Создаём LEGO клиент
	legoConfig := lego.NewConfig(user)
	legoConfig.CADirURL = caURL
	legoConfig.Certificate.KeyType = certcrypto.EC256

	client, err := lego.NewClient(legoConfig)
	if err != nil {
		return nil, fmt.Errorf("lego client: %w", err)
	}

	// Настраиваем challenge провайдер
	switch cfg.Provider {
	case "http01":
		if err := client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", "80")); err != nil {
			return nil, fmt.Errorf("http-01: %w", err)
		}
	case "cloudflare":
		if cfg.CFToken == "" {
			return nil, fmt.Errorf("Cloudflare API token не задан")
		}
		provider := cloudflare.NewDefaultConfig()
		provider.AuthToken = cfg.CFToken
		provider.ZoneToken = cfg.CFToken
		cp, err := cloudflare.NewDNSProviderConfig(provider)
		if err != nil {
			return nil, fmt.Errorf("cloudflare provider: %w", err)
		}
		if err := client.Challenge.SetDNS01Provider(cp); err != nil {
			return nil, fmt.Errorf("cloudflare provider: %w", err)
		}
	default:
		return nil, fmt.Errorf("неизвестный провайдер: %s", cfg.Provider)
	}

	// Регистрация если нет
	if user.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("регистрация: %w", err)
		}
		user.Registration = reg
		if err := saveRegistration(LEAccountFile, reg); err != nil {
			return nil, fmt.Errorf("файл аккаунта: %w", err)
		}
	}

	// Запрашиваем сертификат
	request := certificate.ObtainRequest{
		Domains: []string{domain},
		Bundle:  true,
	}
	certs, err := client.Certificate.Obtain(request)
	if err != nil {
		return nil, fmt.Errorf("выпуск сертификата: %w", err)
	}

	// Сохраняем файлы
	certPath := filepath.Join(certDir, "certificate.crt")
	keyPath := filepath.Join(certDir, "private.key")

	if err := files.WriteAtomic(keyPath, certs.PrivateKey, 0600); err != nil {
		return nil, err
	}
	if err := files.WriteAtomic(certPath, certs.Certificate, 0644); err != nil {
		return nil, err
	}

	// Парсим даты
	issued, expires := parseCertDates(certs.Certificate)

	return &LEResult{
		CertPath:  certPath,
		KeyPath:   keyPath,
		IssuedAt:  issued,
		ExpiresAt: expires,
	}, nil
}

// RemoveFiles стирает сертификат и закрытый ключ домена.
func RemoveFiles(domain string) error { return removeFiles(LEDirectory, domain) }

func removeFiles(root, domain string) error {
	if domain == "" || domain == "." || domain == ".." || strings.ContainsAny(domain, `/\`) {
		return nil // не имя папки: по такому домену ничего не выпускалось
	}
	dir := filepath.Join(root, domain)
	// Рядом с папками доменов лежат файлы аккаунта, их трогать нельзя.
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) || err == nil && !info.IsDir() {
		return nil
	}
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

func parseCertDates(certPEM []byte) (issued, expires *time.Time) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return
	}
	i := cert.NotBefore
	e := cert.NotAfter
	return &i, &e
}

// loadOrCreateKey создаёт ключ, только если файла ещё нет. Повреждённый ключ —
// ошибка: новый молча отвязал бы нас от аккаунта Let's Encrypt.
func loadOrCreateKey(path string) (crypto.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("файл %s повреждён", path)
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, files.WriteAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0600)
}

type savedRegistration struct {
	Body *registration.Resource
}

func saveRegistration(path string, reg *registration.Resource) error {
	data, err := json.Marshal(&savedRegistration{Body: reg})
	if err != nil {
		return err
	}
	return files.WriteAtomic(path, data, 0600)
}

func loadRegistration(path string) (*registration.Resource, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s savedRegistration
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return s.Body, nil
}

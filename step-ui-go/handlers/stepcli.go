package handlers

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"step-ui/config"
	"step-ui/models"
)

// Команды step ходят в CA по сети. Без ограничения по времени зависший CA
// держал бы страницы открытыми бесконечно.
const (
	stepIssueTimeout  = 90 * time.Second
	stepRevokeTimeout = 30 * time.Second
	stepQueryTimeout  = 5 * time.Second
)

var ansiCodes = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")

// runStep запускает step CLI и возвращает его stdout. Переменная, чтобы тесты
// могли обойтись без настоящего CA.
//
// Команда не привязана к запросу браузера: закрытая вкладка не должна прервать
// выпуск между ответом CA и записью в базу.
var runStep = func(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "step", args...)
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return "", fmt.Errorf("step не ответил за %s", timeout)
	}
	if err != nil {
		text := strings.TrimSpace(ansiCodes.ReplaceAllString(stderr.String()+"\n"+stdout.String(), ""))
		if text == "" {
			return "", err
		}
		return "", errors.New(text)
	}
	return stdout.String(), nil
}

// certSpec — что именно выпускать. Пустой SANs означает «только Subject».
type certSpec struct {
	Subject  string
	SANs     []string
	Duration string
	KeyType  string
}

func issueCert(spec certSpec, certPath, keyPath string, cfg *config.Config) error {
	args := []string{
		"ca", "certificate",
		"--ca-url", cfg.CAURL,
		"--root", cfg.RootCert,
		"--provisioner", cfg.Provisioner,
		"--provisioner-password-file", cfg.PasswordFile,
		"--not-after", spec.Duration,
		"--force",
	}
	switch kind, param, _ := strings.Cut(spec.KeyType, ":"); kind {
	case "EC", "OKP":
		args = append(args, "--kty", kind, "--curve", param)
	case "RSA":
		args = append(args, "--kty", "RSA", "--size", param)
	}
	for _, san := range spec.SANs {
		args = append(args, "--san", san)
	}
	args = append(args, spec.Subject, certPath, keyPath)
	log.Printf("[step-cli] step %s", strings.Join(args, " "))
	_, err := runStep(stepIssueTimeout, args...)
	return err
}

// revokeSerial отзывает сертификат по серийному номеру.
//
// Отзыв через файлы (--cert/--key) не подходит: после перевыпуска по тому же
// пути лежит уже новый сертификат, а у импортированных без ключа его нет вовсе.
func revokeSerial(serial string, cfg *config.Config) error {
	if serial == "" || strings.Trim(serial, "0123456789") != "" {
		return fmt.Errorf("в базе нет корректного серийного номера сертификата")
	}
	token, err := runStep(stepRevokeTimeout, "ca", "token", "--revoke",
		"--ca-url", cfg.CAURL,
		"--root", cfg.RootCert,
		"--provisioner", cfg.Provisioner,
		"--provisioner-password-file", cfg.PasswordFile,
		serial)
	if err != nil {
		return err
	}
	if token = strings.TrimSpace(token); token == "" {
		return fmt.Errorf("step не выдал токен отзыва")
	}
	_, err = runStep(stepRevokeTimeout, "ca", "revoke",
		"--ca-url", cfg.CAURL,
		"--root", cfg.RootCert,
		"--token", token,
		serial)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "already revoked") {
		return nil
	}
	return err
}

func (h *Handler) caOnline() bool {
	_, err := runStep(stepQueryTimeout, "ca", "health", "--ca-url", h.cfg.CAURL, "--root", h.cfg.RootCert)
	return err == nil
}

// issuedByOtherCA сообщает, что сертификат точно выпущен не этим CA. step-ca
// без проверки принимает на отзыв любой номер, поэтому для чужого сертификата
// он ответил бы «успешно», хотя отзыв ни на что не влияет.
func (h *Handler) issuedByOtherCA(c *models.Certificate) bool {
	bundle, err := readPEMBundle(c.CertPath)
	if err != nil || bundle[0].SerialNumber.String() != c.Serial {
		return false // проверить нечем
	}
	root, rerr := readPEMCert(h.cfg.RootCert)
	intermediate, ierr := readPEMCert(h.intermediateCertPath())
	if rerr != nil || ierr != nil {
		return false
	}
	opts := x509.VerifyOptions{
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		CurrentTime:   bundle[0].NotBefore.Add(2 * time.Minute),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	opts.Roots.AddCert(root)
	opts.Intermediates.AddCert(intermediate)
	for _, c := range bundle[1:] {
		opts.Intermediates.AddCert(c)
	}
	_, err = bundle[0].Verify(opts)
	var unknown x509.UnknownAuthorityError
	return errors.As(err, &unknown)
}

// caConfig — нужная интерфейсу часть ca.json.
type caConfig struct {
	InsecureAddress string `json:"insecureAddress"`
	CRL             struct {
		Enabled bool   `json:"enabled"`
		URL     string `json:"idpURL"`
	} `json:"crl"`
}

func (h *Handler) caConfigPath() string {
	return filepath.Join(filepath.Dir(filepath.Dir(h.cfg.RootCert)), "config", "ca.json")
}

func (h *Handler) readCAConfig() (caConfig, error) {
	var cfg caConfig
	raw, err := os.ReadFile(h.caConfigPath())
	if err == nil {
		err = json.Unmarshal(raw, &cfg)
	}
	return cfg, err
}

// revokedText объясняет, что отзыв меняет для клиентов. Без CRL он в step-ca
// пассивный: запрещает только продление.
func (h *Handler) revokedText(c *models.Certificate) string {
	if cfg, err := h.readCAConfig(); err != nil || !cfg.CRL.Enabled {
		return "Сертификат отозван: CA больше его не продлит. Список отзыва (CRL) в CA выключен, поэтому клиенты будут доверять ему до конца срока"
	}
	cert, err := readPEMCert(c.CertPath)
	if err == nil && cert.SerialNumber.String() == c.Serial && len(cert.CRLDistributionPoints) == 0 {
		return "Сертификат отозван и внесён в список отзыва (CRL). Но адреса списка в нём нет, он выпущен до включения CRL: клиенты без ручной настройки будут доверять ему до конца срока"
	}
	return "Сертификат отозван. Клиенты, которые проверяют CRL, узнают об этом в течение суток"
}

// checkCRL скачивает список отзыва так же, как это делают клиенты.
func (h *Handler) checkCRL(ctx context.Context, checks *[]HealthCheck) {
	add := func(status, detail string) {
		*checks = append(*checks, HealthCheck{Name: "Revocation list (CRL)", Status: status, Detail: detail})
	}
	cfg, err := h.readCAConfig()
	if err != nil {
		add("warn", "cannot read ca.json: "+err.Error())
		return
	}
	if !cfg.CRL.Enabled {
		add("warn", "disabled: clients trust revoked certificates until they expire")
		return
	}
	list, err := h.fetchCRL(ctx, cfg.InsecureAddress)
	if err != nil {
		add("err", err.Error())
		return
	}
	issuer, err := readPEMCert(h.intermediateCertPath())
	if err == nil {
		err = list.CheckSignatureFrom(issuer)
	}
	switch {
	case err != nil:
		add("err", "signature is not verified: "+err.Error())
	case time.Now().After(list.NextUpdate):
		add("err", "outdated since "+list.NextUpdate.Local().Format("2006-01-02 15:04"))
	default:
		add("ok", fmt.Sprintf("%d revoked, next update before %s, published at %s",
			len(list.RevokedCertificateEntries), list.NextUpdate.Local().Format("2006-01-02 15:04"), cfg.CRL.URL))
	}
}

func (h *Handler) fetchCRL(ctx context.Context, insecureAddress string) (*x509.RevocationList, error) {
	ca, err := url.Parse(h.cfg.CAURL)
	if err != nil {
		return nil, err
	}
	_, port, err := net.SplitHostPort(insecureAddress)
	if err != nil {
		return nil, fmt.Errorf("insecureAddress %q in ca.json: %w", insecureAddress, err)
	}
	ctx, cancel := context.WithTimeout(ctx, stepQueryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(ca.Hostname(), port)+"/1.0/crl", nil)
	if err != nil {
		return nil, err
	}
	// CA в той же сети Docker, прокси из окружения ему не нужен.
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", req.URL, resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	return x509.ParseRevocationList(raw)
}

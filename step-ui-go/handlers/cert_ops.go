package handlers

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	appdb "step-ui/db"
	"step-ui/models"
)

type IssuePolicy struct {
	Template string
	Duration string
	KeyType  string
}

const (
	defaultCertDuration = "8760h"
	defaultKeyType      = "EC:P-256"
	// Файл сертификата или ключа больше мегабайта — точно не то, что нужно.
	maxCertFile = 1 << 20
)

var issueTemplates = map[string]IssuePolicy{
	"server":   {Template: "server", Duration: "8760h", KeyType: "EC:P-256"},
	"internal": {Template: "internal", Duration: "87600h", KeyType: "EC:P-256"},
	"wildcard": {Template: "wildcard", Duration: "8760h", KeyType: "EC:P-256"},
	"client":   {Template: "client", Duration: "8760h", KeyType: "EC:P-256"},
}

var allowedIssueDurations = map[string]bool{
	"720h": true, "4380h": true, "8760h": true, "87600h": true,
}

var allowedIssueKeyTypes = map[string]bool{
	"EC:P-256": true, "EC:P-384": true, "RSA:2048": true, "RSA:4096": true,
}

func normalizeIssuePolicy(template, duration, keyType, domain string) (IssuePolicy, error) {
	template = strings.TrimSpace(strings.ToLower(template))
	if template == "" {
		template = "server"
	}
	policy, ok := issueTemplates[template]
	if !ok {
		return IssuePolicy{}, fmt.Errorf("unknown certificate template: %s", template)
	}
	if allowedIssueDurations[duration] {
		policy.Duration = duration
	}
	if allowedIssueKeyTypes[keyType] {
		policy.KeyType = keyType
	}
	if policy.Template == "wildcard" && !strings.HasPrefix(strings.TrimSpace(domain), "*.") {
		return IssuePolicy{}, fmt.Errorf("wildcard template requires domain like *.example.com")
	}
	return policy, nil
}

// checkSubject не пропускает имена, которые step принял бы за свой параметр.
func checkSubject(name string) error {
	if strings.HasPrefix(name, "-") {
		return fmt.Errorf("имя не может начинаться с дефиса")
	}
	if len(name) > 255 || strings.ContainsFunc(name, unicode.IsControl) {
		return fmt.Errorf("имя слишком длинное или содержит недопустимые символы")
	}
	return nil
}

// errReplaced — на диске по пути этой записи лежит уже другой сертификат.
var errReplaced = errors.New("на диске уже лежит более новый сертификат, перевыпускайте его")

// renewSpec берёт параметры перевыпуска из самого сертификата, чтобы сохранились
// все имена, срок действия и тип ключа.
func renewSpec(c *models.Certificate) (certSpec, error) {
	spec := certSpec{Subject: c.Domain, Duration: defaultCertDuration, KeyType: c.KeyType}
	cert, err := readPEMCert(c.CertPath)
	if err != nil {
		// Файла нет или он испорчен: остаётся то, что записано в базе.
		log.Printf("renew: cert id=%d: %v, using stored parameters", c.ID, err)
		switch spec.KeyType {
		case "EC":
			spec.KeyType = defaultKeyType
		case "RSA":
			spec.KeyType = "RSA:2048"
		}
		if !strings.Contains(spec.KeyType, ":") {
			spec.KeyType = defaultKeyType
		}
		return spec, checkSubject(spec.Subject)
	}
	if cert.SerialNumber.String() != c.Serial {
		return spec, errReplaced
	}
	spec.Subject = certMainName(cert, c.Domain)
	spec.SANs = append(spec.SANs, cert.DNSNames...)
	spec.SANs = append(spec.SANs, ipStrings(cert.IPAddresses)...)
	spec.SANs = append(spec.SANs, cert.EmailAddresses...)
	for _, u := range cert.URIs {
		spec.SANs = append(spec.SANs, u.String())
	}
	if spec.KeyType = certKeyType(cert); !strings.Contains(spec.KeyType, ":") {
		spec.KeyType = defaultKeyType
	}
	// CA сдвигает начало срока на минуту назад, поэтому отбрасываем минуты.
	if hours := int(cert.NotAfter.Sub(cert.NotBefore).Hours()); hours > 0 {
		spec.Duration = fmt.Sprintf("%dh", hours)
	}
	return spec, checkSubject(spec.Subject)
}

// certMainName возвращает имя из самого сертификата.
func certMainName(cert *x509.Certificate, fallback string) string {
	switch {
	case cert.Subject.CommonName != "":
		return cert.Subject.CommonName
	case len(cert.DNSNames) > 0:
		return cert.DNSNames[0]
	case len(cert.IPAddresses) > 0:
		return cert.IPAddresses[0].String()
	}
	return fallback
}

// certKeyType возвращает тип ключа в том же виде, в каком его принимает выпуск:
// "EC:P-256", "RSA:2048".
func certKeyType(cert *x509.Certificate) string {
	switch k := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "EC:" + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA:%d", k.N.BitLen())
	case ed25519.PublicKey:
		return "OKP:Ed25519"
	default:
		return "Unknown"
	}
}

// certRecord готовит запись для базы по данным самого сертификата.
func certRecord(cert *x509.Certificate, name, domain, certPath, keyPath string) *models.Certificate {
	issued, expires := cert.NotBefore, cert.NotAfter
	return &models.Certificate{
		Name: name, Domain: domain, CertPath: certPath, KeyPath: keyPath,
		IssuedAt: &issued, ExpiresAt: &expires,
		Serial: cert.SerialNumber.String(), KeyType: certKeyType(cert),
	}
}

// saveIssued записывает в базу только что выпущенный сертификат.
func (h *Handler) saveIssued(name, domain, certPath, keyPath string) error {
	cert, err := readPEMCert(certPath)
	if err != nil {
		return err
	}
	return appdb.InsertCert(h.db, certRecord(cert, name, domain, certPath, keyPath))
}

func parsePEMCert(raw []byte) (*x509.Certificate, error) {
	certs, err := parsePEMBundle(raw)
	if err != nil {
		return nil, err
	}
	return certs[0], nil
}

// parsePEMBundle разбирает все сертификаты из PEM; первым идёт основной.
func parsePEMBundle(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("no PEM certificate found")
	}
	return certs, nil
}

func readPEMBundle(path string) ([]*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parsePEMBundle(raw)
}

func scanExistingCerts(certsDir string, d *sql.DB) []*models.Certificate {
	var found []*models.Certificate
	filepath.WalkDir(certsDir, func(path string, de os.DirEntry, err error) error {
		if err != nil || de.IsDir() || de.Name() != "certificate.crt" {
			return nil
		}
		if _, err := certFileInDir(certsDir, path); err != nil {
			return nil
		}
		cert, err := readPEMCert(path)
		if err != nil {
			return nil
		}
		// Проверяем не в базе ли уже
		if c, err := appdb.GetCertBySerial(d, cert.SerialNumber.String()); err != nil || c != nil {
			return nil
		}
		dir := filepath.Dir(path)
		keyPath := filepath.Join(dir, "private.key")
		if _, err := certFileInDir(certsDir, keyPath); err != nil {
			keyPath = ""
		}
		name := filepath.Base(dir)
		found = append(found, certRecord(cert, name, certMainName(cert, name), path, keyPath))
		return nil
	})
	return found
}

var errOutsideCertsDir = errors.New("path is outside the certificates directory")

// serverPath дополняет путь из формы импорта: ведущий "/" там нарисован рядом
// с полем и в само значение не входит.
func serverPath(p string) string {
	if p == "" || filepath.IsAbs(p) || strings.HasPrefix(p, "/") {
		return p
	}
	return "/" + p
}

// pathInCertsDir проверяет, что path лежит внутри baseDir с учётом ".." и
// символических ссылок. Самого файла может ещё не быть, но его папка должна
// существовать.
func pathInCertsDir(baseDir, path string) (string, error) {
	base, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		return "", err
	}
	path = filepath.Clean(path)
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		if _, lerr := os.Lstat(path); !os.IsNotExist(lerr) {
			return "", err // файл есть, но ссылка битая или нет доступа
		}
		parent, perr := filepath.EvalSymlinks(filepath.Dir(path))
		if perr != nil {
			return "", perr
		}
		resolved = filepath.Join(parent, filepath.Base(path))
	}
	rel, err := filepath.Rel(base, resolved)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errOutsideCertsDir
	}
	return path, nil
}

// certFileInDir — то же, но файл обязан существовать и быть обычным файлом.
func certFileInDir(baseDir, path string) (string, error) {
	path, err := pathInCertsDir(baseDir, path)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file: %s", path)
	}
	return path, nil
}

// sanitizeName превращает название в имя папки. Точка в начале заменяется, иначе
// название "." указывало бы на сам каталог сертификатов.
func sanitizeName(name string) string {
	replacer := strings.NewReplacer(
		" ", "_", "/", "_", "\\", "_",
		"..", "_", "<", "_", ">", "_",
	)
	name = replacer.Replace(name)
	if strings.HasPrefix(name, ".") {
		name = "_" + name[1:]
	}
	return name
}

// newCertDir создаёт папку для сертификата с данным названием.
func (h *Handler) newCertDir(name string) (string, error) {
	dir := filepath.Join(h.cfg.CertsDir, sanitizeName(name))
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	_, err := pathInCertsDir(h.cfg.CertsDir, dir)
	return dir, err
}

// readUpload читает загруженный файл в память; nil — файл не приложен.
func readUpload(r *http.Request, field string) ([]byte, error) {
	f, _, err := r.FormFile(field)
	if errors.Is(err, http.ErrMissingFile) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCertFile+1))
	if err == nil && len(raw) > maxCertFile {
		err = fmt.Errorf("файл больше %d МБ", maxCertFile>>20)
	}
	return raw, err
}

// attachment собирает Content-Disposition: имя может содержать кавычки и кириллицу.
func attachment(filename string) string {
	return mime.FormatMediaType("attachment", map[string]string{"filename": filename})
}

func trimStr(s string) string {
	return strings.TrimSpace(s)
}

// daysLeftVal округляет вверх: сертификат, которому осталось несколько часов,
// ещё действует и просроченным не считается.
func daysLeftVal(t *time.Time) int {
	if t == nil {
		return 999
	}
	return int(math.Ceil(time.Until(*t).Hours() / 24))
}

// certState — состояние для показа: база не меняет статус, когда срок истёк.
func certState(c *models.Certificate) string {
	if c.Status == appdb.CertActive && daysLeftVal(c.ExpiresAt) <= 0 {
		return "expired"
	}
	return c.Status
}

func certStateLabel(state string) string {
	switch state {
	case appdb.CertActive:
		return "активен"
	case appdb.CertReplaced:
		return "заменён"
	case appdb.CertRevoked:
		return "отозван"
	case "expired":
		return "истёк"
	}
	return state
}

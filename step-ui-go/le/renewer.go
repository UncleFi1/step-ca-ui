package le

import (
	"database/sql"
	"fmt"
	"log"
	"time"

	appdb "step-ui/db"
	"step-ui/models"
)

// ProcessFunc обновляет один сертификат, который уже помечен как выполняющийся.
type ProcessFunc func(cert *models.LECertificate, action string)

// StartRenewer запускает фоновую горутину которая проверяет сертификаты каждые 24 часа
func StartRenewer(db *sql.DB, process ProcessFunc) {
	go func() {
		log.Println("[LE] Auto-renewer started (checks every 24h)")
		// Первая проверка через 5 минут после старта
		time.Sleep(5 * time.Minute)
		for {
			RunRenewal(db, process)
			time.Sleep(24 * time.Hour)
		}
	}()
}

// RunRenewal обновляет сертификаты, которым осталось меньше 30 дней.
func RunRenewal(db *sql.DB, process ProcessFunc) {
	if err := appdb.ResetStuckLECerts(db); err != nil {
		log.Printf("[LE] Stuck certificates are not released: %v", err)
	}
	certs, err := appdb.GetLECertsForRenewal(db)
	if err != nil {
		log.Printf("[LE] Renewal check error: %v", err)
		return
	}
	log.Printf("[LE] Certificates to renew: %d", len(certs))
	for _, cert := range certs {
		started, err := appdb.StartLECert(db, cert.ID)
		if err != nil {
			log.Printf("[LE] Cannot start renewal of %s: %v", cert.Domain, err)
			continue
		}
		if !started {
			continue // его уже обновляют вручную
		}
		appdb.AddLELog(db, cert.Domain, "renew", "Начало автоматического обновления")
		process(cert, "renew")
	}
}

// Process выпускает или обновляет сертификат, который уже помечен как
// выполняющийся, и записывает итог в базу.
func Process(db *sql.DB, cert *models.LECertificate, action string) error {
	result, err := issueWithSettings(db, cert)
	if err == nil {
		err = appdb.UpdateLECertPaths(db, cert.ID, result.CertPath, result.KeyPath, result.IssuedAt, result.ExpiresAt)
		if err != nil {
			err = fmt.Errorf("сертификат получен, но не записан в базу: %w", err)
		}
	}
	if err != nil {
		log.Printf("[LE] %s %s failed: %v", action, cert.Domain, err)
		appdb.AddLELog(db, cert.Domain, "error", err.Error())
		if serr := appdb.UpdateLECertStatus(db, cert.ID, "error", err.Error()); serr != nil {
			log.Printf("[LE] %s status is not saved: %v", cert.Domain, serr)
		}
		return err
	}
	appdb.AddLELog(db, cert.Domain, action, "Сертификат получен")
	log.Printf("[LE] %s %s done", action, cert.Domain)
	return nil
}

var issueCert = IssueCert // подменяется в тестах

func issueWithSettings(db *sql.DB, cert *models.LECertificate) (*LEResult, error) {
	settings, err := appdb.GetLESettings(db)
	if err != nil {
		return nil, err
	}
	email, provider := cert.Email, cert.Provider
	if email == "" {
		email = settings.Email
	}
	if provider == "" {
		provider = settings.Provider
	}
	return issueCert(LEConfig{
		Email: email, Domain: cert.Domain, Provider: provider, CFToken: settings.CFToken,
	})
}

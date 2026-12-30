package db

import (
	"database/sql"
	"log"
	"time"

	"step-ui/models"
)

func InitLESchema(d *sql.DB) error {
	schema := `
	CREATE TABLE IF NOT EXISTS le_certificates (
		id         SERIAL PRIMARY KEY,
		domain     VARCHAR(255) NOT NULL UNIQUE,
		email      VARCHAR(255),
		provider   VARCHAR(50) DEFAULT 'http01',
		cert_path  TEXT,
		key_path   TEXT,
		issued_at  TIMESTAMPTZ,
		expires_at TIMESTAMPTZ,
		auto_renew BOOLEAN DEFAULT TRUE,
		status     VARCHAR(20) DEFAULT 'pending',
		last_error TEXT,
		created_at TIMESTAMPTZ DEFAULT NOW(),
		updated_at TIMESTAMPTZ DEFAULT NOW()
	);

	CREATE TABLE IF NOT EXISTS le_settings (
		id            SERIAL PRIMARY KEY,
		email         VARCHAR(255),
		provider      VARCHAR(50) DEFAULT 'http01',
		cf_token      TEXT,
		cf_zone_id    TEXT,
		r53_key_id    TEXT,
		r53_secret    TEXT,
		r53_region    VARCHAR(50) DEFAULT 'us-east-1',
		updated_at    TIMESTAMPTZ DEFAULT NOW()
	);

	CREATE TABLE IF NOT EXISTS le_logs (
		id         SERIAL PRIMARY KEY,
		domain     VARCHAR(255),
		action     VARCHAR(50),
		message    TEXT,
		created_at TIMESTAMPTZ DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_le_logs_created ON le_logs(created_at);

	-- Одна запись настроек
	INSERT INTO le_settings (id, email) VALUES (1, '') ON CONFLICT (id) DO NOTHING;

	-- Выпуск идёт в памяти процесса: после перезапуска продолжать его некому.
	UPDATE le_certificates SET status='error', last_error='Прервано перезапуском, запустите ещё раз',
		updated_at=NOW() WHERE status='pending';
	`
	_, err := d.Exec(schema)
	return err
}

// ─── LE Certificates ──────────────────────────────────────────────────────────

const leColumns = `id,domain,COALESCE(email,''),COALESCE(provider,'http01'),
	COALESCE(cert_path,''),COALESCE(key_path,''),issued_at,expires_at,
	auto_renew,COALESCE(status,'pending'),COALESCE(last_error,''),created_at,updated_at`

func queryLECerts(d *sql.DB, tail string, args ...interface{}) ([]*models.LECertificate, error) {
	rows, err := d.Query(`SELECT `+leColumns+` FROM le_certificates `+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var certs []*models.LECertificate
	for rows.Next() {
		c := &models.LECertificate{}
		if err := rows.Scan(&c.ID, &c.Domain, &c.Email, &c.Provider,
			&c.CertPath, &c.KeyPath, &c.IssuedAt, &c.ExpiresAt,
			&c.AutoRenew, &c.Status, &c.LastError, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	return certs, rows.Err()
}

func GetLECerts(d *sql.DB) ([]*models.LECertificate, error) {
	return queryLECerts(d, `ORDER BY created_at DESC`)
}

// GetLECert возвращает nil без ошибки, если записи нет.
func GetLECert(d *sql.DB, id int) (*models.LECertificate, error) {
	certs, err := queryLECerts(d, `WHERE id=$1`, id)
	if err != nil || len(certs) == 0 {
		return nil, err
	}
	return certs[0], nil
}

// GetLECertsForRenewal включает и сертификаты, прошлое обновление которых не
// удалось: иначе один сбой навсегда выключал бы автообновление.
func GetLECertsForRenewal(d *sql.DB) ([]*models.LECertificate, error) {
	return queryLECerts(d, `WHERE auto_renew=true AND status IN ('active','error')
		AND expires_at < NOW() + INTERVAL '30 days' ORDER BY expires_at`)
}

func CreateLECert(d *sql.DB, domain, email, provider string, autoRenew bool) (int, error) {
	var id int
	err := d.QueryRow(`INSERT INTO le_certificates (domain,email,provider,auto_renew,status)
		VALUES ($1,$2,$3,$4,'pending') RETURNING id`,
		domain, email, provider, autoRenew).Scan(&id)
	return id, err
}

// ResetStuckLECerts освобождает сертификаты, итог которых не записался, потому
// что база была недоступна. Иначе они выпускались бы вечно, и ни обновить, ни
// удалить их было бы нельзя. Выпуск идёт минуты, но по одному: 12 часов хватает
// и на длинную очередь.
func ResetStuckLECerts(d *sql.DB) error {
	_, err := d.Exec(`UPDATE le_certificates SET status='error',
		last_error='Последнее действие не завершено: база данных не ответила. Повторите его',updated_at=NOW()
		WHERE status='pending' AND updated_at < NOW() - INTERVAL '12 hours'`)
	return err
}

// StartLECert помечает сертификат как выполняющийся. false — его уже выпускают.
func StartLECert(d *sql.DB, id int) (bool, error) {
	res, err := d.Exec(`UPDATE le_certificates SET status='pending',last_error='',updated_at=NOW()
		WHERE id=$1 AND status IS DISTINCT FROM 'pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func UpdateLECertStatus(d *sql.DB, id int, status, lastError string) error {
	_, err := d.Exec(`UPDATE le_certificates SET status=$1,last_error=$2,updated_at=NOW() WHERE id=$3`,
		status, lastError, id)
	return err
}

func UpdateLECertPaths(d *sql.DB, id int, certPath, keyPath string, issuedAt, expiresAt *time.Time) error {
	_, err := d.Exec(`UPDATE le_certificates SET cert_path=$1,key_path=$2,issued_at=$3,expires_at=$4,
		status='active',last_error='',updated_at=NOW() WHERE id=$5`,
		certPath, keyPath, issuedAt, expiresAt, id)
	return err
}

func UpdateLECertAutoRenew(d *sql.DB, id int, autoRenew bool) error {
	_, err := d.Exec(`UPDATE le_certificates SET auto_renew=$1,updated_at=NOW() WHERE id=$2`, autoRenew, id)
	return err
}

func DeleteLECert(d *sql.DB, id int) error {
	_, err := d.Exec(`DELETE FROM le_certificates WHERE id=$1`, id)
	return err
}

// ─── LE Settings ──────────────────────────────────────────────────────────────

func GetLESettings(d *sql.DB) (*models.LESettings, error) {
	s := &models.LESettings{}
	err := d.QueryRow(`SELECT id,COALESCE(email,''),COALESCE(provider,'http01'),
		COALESCE(cf_token,''),COALESCE(cf_zone_id,''),
		COALESCE(r53_key_id,''),COALESCE(r53_secret,''),COALESCE(r53_region,'us-east-1'),
		updated_at FROM le_settings WHERE id=1`).
		Scan(&s.ID, &s.Email, &s.Provider, &s.CFToken, &s.CFZoneID,
			&s.R53KeyID, &s.R53SecretKey, &s.R53Region, &s.UpdatedAt)
	if err == sql.ErrNoRows {
		return &models.LESettings{Provider: "http01"}, nil
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

func SaveLESettings(d *sql.DB, s *models.LESettings) error {
	_, err := d.Exec(`INSERT INTO le_settings (id,email,provider,cf_token,cf_zone_id,r53_key_id,r53_secret,r53_region,updated_at)
		VALUES (1,$1,$2,$3,$4,$5,$6,$7,NOW())
		ON CONFLICT (id) DO UPDATE SET
			email=$1,provider=$2,cf_token=$3,cf_zone_id=$4,
			r53_key_id=$5,r53_secret=$6,r53_region=$7,updated_at=NOW()`,
		s.Email, s.Provider, s.CFToken, s.CFZoneID,
		s.R53KeyID, s.R53SecretKey, s.R53Region)
	return err
}

// ─── LE Logs ──────────────────────────────────────────────────────────────────

func AddLELog(d *sql.DB, domain, action, message string) {
	if _, err := d.Exec(`INSERT INTO le_logs (domain,action,message) VALUES ($1,$2,$3)`, domain, action, message); err != nil {
		log.Printf("[LE] log is not saved: %s %s: %v", domain, action, err)
	}
}

func GetLELogs(d *sql.DB, domain string, limit int) ([]*models.LELog, error) {
	var rows *sql.Rows
	var err error
	if domain != "" {
		rows, err = d.Query(`SELECT id,COALESCE(domain,''),COALESCE(action,''),COALESCE(message,''),created_at
			FROM le_logs WHERE domain=$1 ORDER BY created_at DESC LIMIT $2`, domain, limit)
	} else {
		rows, err = d.Query(`SELECT id,COALESCE(domain,''),COALESCE(action,''),COALESCE(message,''),created_at
			FROM le_logs ORDER BY created_at DESC LIMIT $1`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var logs []*models.LELog
	for rows.Next() {
		l := &models.LELog{}
		if err := rows.Scan(&l.ID, &l.Domain, &l.Action, &l.Message, &l.CreatedAt); err != nil {
			return nil, err
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

// ─── Stats ────────────────────────────────────────────────────────────────────

// GetLEStats считает по сроку, а не по статусу: сертификат, который не удалось
// обновить, ещё действует и как раз истекает.
func GetLEStats(d *sql.DB) (total, active, expiringSoon, expired int, err error) {
	err = d.QueryRow(`SELECT COUNT(*),
		COUNT(*) FILTER (WHERE expires_at > NOW()),
		COUNT(*) FILTER (WHERE expires_at > NOW() AND expires_at < NOW() + INTERVAL '30 days'),
		COUNT(*) FILTER (WHERE expires_at <= NOW())
		FROM le_certificates`).Scan(&total, &active, &expiringSoon, &expired)
	return
}

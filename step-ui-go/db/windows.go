package db

import (
	"database/sql"
	"errors"
	"time"

	"step-ui/models"
)

// Состояния машины с Windows.
const (
	WinWaiting = "waiting" // в списке, но сертификата ещё не получала
	WinActive  = "active"
	WinBlocked = "blocked" // отключена: сертификат отозван, новый не выдаётся
)

func InitWindowsSchema(d *sql.DB) error {
	_, err := d.Exec(`
	CREATE TABLE IF NOT EXISTS win_codes (
		id         VARCHAR(32) PRIMARY KEY,
		secret     VARCHAR(64) NOT NULL,
		created_by VARCHAR(100) NOT NULL DEFAULT '',
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		expires_at TIMESTAMPTZ NOT NULL
	);
	CREATE TABLE IF NOT EXISTS win_machines (
		id          VARCHAR(32) PRIMARY KEY,
		name        VARCHAR(255) UNIQUE NOT NULL,
		extra_names TEXT NOT NULL DEFAULT '',
		status      VARCHAR(20) NOT NULL DEFAULT 'waiting',
		cert_hours  INT NOT NULL,
		rdp         BOOLEAN NOT NULL DEFAULT false,
		iis_site    TEXT NOT NULL DEFAULT '',
		code_id     VARCHAR(32) NOT NULL DEFAULT '',
		code_key    VARCHAR(64) NOT NULL DEFAULT '',
		serial      VARCHAR(100) NOT NULL DEFAULT '',
		cert_pem    TEXT NOT NULL DEFAULT '',
		next_serial VARCHAR(100) NOT NULL DEFAULT '',
		next_pem    TEXT NOT NULL DEFAULT '',
		expires_at  TIMESTAMPTZ,
		last_seen   TIMESTAMPTZ,
		last_ip     VARCHAR(45) NOT NULL DEFAULT '',
		os          VARCHAR(200) NOT NULL DEFAULT '',
		last_error  TEXT NOT NULL DEFAULT '',
		created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);
	DELETE FROM win_codes WHERE expires_at < NOW() - INTERVAL '30 days';
	`)
	return err
}

func CreateWinCode(d *sql.DB, c *models.WinCode) error {
	_, err := d.Exec(`INSERT INTO win_codes (id,secret,created_by,expires_at) VALUES ($1,$2,$3,$4)`,
		c.ID, c.Secret, c.CreatedBy, c.ExpiresAt)
	return err
}

// GetWinCode возвращает nil без ошибки, если кода нет или его срок вышел.
func GetWinCode(d *sql.DB, id string) (*models.WinCode, error) {
	c := &models.WinCode{}
	err := d.QueryRow(`SELECT id,secret,created_by,expires_at FROM win_codes WHERE id=$1 AND expires_at > NOW()`, id).
		Scan(&c.ID, &c.Secret, &c.CreatedBy, &c.ExpiresAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

var ErrWinBlocked = errors.New("machine is blocked")

// AddWinMachine добавляет машину в список или заново разрешает получить сертификат той, что в
// нём уже есть. Действующий сертификат при этом остаётся в силе до получения нового, а ошибка на
// странице — до следующего отчёта: добавление её не исправляет.
// Отключённую машину возвращает в работу только unblock, и только когда всё прежнее отозвано:
// иначе вместе с ней ожил бы и старый ключ.
func AddWinMachine(d *sql.DB, m *models.WinMachine, unblock bool) error {
	res, err := d.Exec(`INSERT INTO win_machines (id,name,extra_names,cert_hours,rdp,iis_site,code_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (name) DO UPDATE SET extra_names=$3,cert_hours=$4,rdp=$5,iis_site=$6,code_id=$7,code_key='',
			last_error=CASE WHEN win_machines.status='blocked' THEN '' ELSE win_machines.last_error END,
			status=CASE WHEN win_machines.status='blocked' THEN 'waiting' ELSE win_machines.status END
		WHERE win_machines.status<>'blocked' OR ($8 AND win_machines.serial='' AND win_machines.next_serial='')`,
		m.ID, m.Name, m.ExtraNames, m.CertHours, m.RDP, m.IISSite, m.CodeID, unblock)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(ErrWinBlocked, err)
	}
	return nil
}

const winColumns = `id,name,extra_names,status,cert_hours,rdp,iis_site,code_id,code_key,serial,cert_pem,next_serial,next_pem,` +
	`expires_at,last_seen,last_ip,os,last_error`

func scanWinMachine(row interface{ Scan(...interface{}) error }) (*models.WinMachine, error) {
	m := &models.WinMachine{}
	if err := row.Scan(&m.ID, &m.Name, &m.ExtraNames, &m.Status, &m.CertHours, &m.RDP, &m.IISSite, &m.CodeID, &m.CodeKey,
		&m.Serial, &m.CertPEM, &m.NextSerial, &m.NextPEM, &m.ExpiresAt, &m.LastSeen, &m.LastIP, &m.OS, &m.LastError); err != nil {
		return nil, err
	}
	return m, nil
}

func getWinMachine(d *sql.DB, where, arg string) (*models.WinMachine, error) {
	m, err := scanWinMachine(d.QueryRow(`SELECT `+winColumns+` FROM win_machines WHERE `+where, arg))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return m, err
}

// GetWinMachine и GetWinMachineByName возвращают nil без ошибки, если машины нет в списке.
func GetWinMachine(d *sql.DB, id string) (*models.WinMachine, error) {
	return getWinMachine(d, `id=$1`, id)
}

func GetWinMachineByName(d *sql.DB, name string) (*models.WinMachine, error) {
	return getWinMachine(d, `name=$1`, name)
}

func GetWinMachines(d *sql.DB) ([]*models.WinMachine, error) {
	rows, err := d.Query(`SELECT ` + winColumns + ` FROM win_machines ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []*models.WinMachine
	for rows.Next() {
		m, err := scanWinMachine(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	return list, rows.Err()
}

// SetWinNext запоминает выпущенный сертификат. Прежний остаётся в силе, пока машина не сообщит,
// что установила новый: ответ мог до неё не дойти. codeKey — отпечаток ключа, которому выдан
// сертификат по коду codeID, для продления он пуст. Пока CA подписывал запрос, машине могли
// выдать другой код: тот остаётся нетронутым.
func SetWinNext(d *sql.DB, id, serial, certPEM, codeKey, codeID string) error {
	_, err := d.Exec(`UPDATE win_machines SET next_serial=$2,next_pem=$3,code_key=CASE WHEN code_id=$5 THEN $4 ELSE '' END WHERE id=$1`,
		id, serial, certPEM, codeKey, codeID)
	return err
}

// ConfirmWinCert отмечает, что машина установила сертификат serial. Если он выдан по коду, код
// больше не действует. Обычное продление кода не касается: его могли выдать для новой машины.
func ConfirmWinCert(d *sql.DB, id, serial string, expiresAt time.Time) error {
	_, err := d.Exec(`UPDATE win_machines SET status='active',serial=next_serial,cert_pem=next_pem,next_serial='',next_pem='',
		code_id=CASE WHEN code_key<>'' THEN '' ELSE code_id END,code_key='',expires_at=$3
		WHERE id=$1 AND next_serial=$2 AND status<>'blocked'`, id, serial, expiresAt)
	return err
}

// ReportWinMachine записывает, что машина о себе сообщила.
func ReportWinMachine(d *sql.DB, id, ip, os, lastError string) error {
	_, err := d.Exec(`UPDATE win_machines SET last_seen=NOW(),last_ip=$2,os=$3,last_error=$4 WHERE id=$1`,
		id, cleanText(ip, 45), cleanText(os, 200), cleanText(lastError, 2000))
	return err
}

func BlockWinMachine(d *sql.DB, id string) error {
	_, err := d.Exec(`UPDATE win_machines SET status='blocked',code_id='',code_key='' WHERE id=$1`, id)
	return err
}

// ForgetWinCerts забывает сертификаты отключённой машины, когда все они отозваны.
func ForgetWinCerts(d *sql.DB, id string) error {
	_, err := d.Exec(`UPDATE win_machines SET serial='',cert_pem='',next_serial='',next_pem='',expires_at=NULL
		WHERE id=$1 AND status='blocked'`, id)
	return err
}

func DeleteWinMachine(d *sql.DB, id string) error {
	_, err := d.Exec(`DELETE FROM win_machines WHERE id=$1`, id)
	return err
}

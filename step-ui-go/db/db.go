package db

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/lib/pq"
	"step-ui/models"
	"step-ui/security"
)

// IsDuplicate сообщает, что запись с таким уникальным значением уже есть.
func IsDuplicate(err error) bool {
	var e *pq.Error
	return errors.As(err, &e) && e.Code == "23505"
}

func Connect(dsn string) (*sql.DB, error) {
	conn, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(25)
	conn.SetMaxIdleConns(5)
	conn.SetConnMaxLifetime(5 * time.Minute)
	if err = conn.Ping(); err != nil {
		return nil, fmt.Errorf("db ping failed: %w", err)
	}
	return conn, nil
}

func InitSchema(d *sql.DB) error {
	schema := `
	CREATE TABLE IF NOT EXISTS users (
		id           SERIAL PRIMARY KEY,
		username     VARCHAR(100) UNIQUE NOT NULL,
		password_hash VARCHAR(255) NOT NULL,
		role         VARCHAR(20) DEFAULT 'viewer',
		is_active    BOOLEAN DEFAULT TRUE,
		created_at   TIMESTAMPTZ DEFAULT NOW(),
		last_login   TIMESTAMPTZ,
		last_ip      VARCHAR(45)
	);

	CREATE TABLE IF NOT EXISTS auth_log (
		id         SERIAL PRIMARY KEY,
		username   VARCHAR(100),
		ip         VARCHAR(45),
		success    BOOLEAN,
		reason     TEXT,
		created_at TIMESTAMPTZ DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_auth_log_username ON auth_log(username);
	CREATE INDEX IF NOT EXISTS idx_auth_log_created  ON auth_log(created_at);

	CREATE TABLE IF NOT EXISTS certificates (
		id         SERIAL PRIMARY KEY,
		name       VARCHAR(255) NOT NULL,
		domain     VARCHAR(255) NOT NULL,
		cert_path  TEXT,
		key_path   TEXT,
		issued_at  TIMESTAMPTZ,
		expires_at TIMESTAMPTZ,
		serial     VARCHAR(100) UNIQUE,
		status     VARCHAR(20) DEFAULT 'active',
		key_type   VARCHAR(50),
		created_at TIMESTAMPTZ DEFAULT NOW()
	);

	CREATE TABLE IF NOT EXISTS cert_history (
		id         SERIAL PRIMARY KEY,
		action     VARCHAR(50) NOT NULL,
		cert_name  VARCHAR(255) NOT NULL,
		domain     VARCHAR(255),
		details    TEXT,
		username   VARCHAR(100),
		role       VARCHAR(20),
		created_at TIMESTAMPTZ DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_hist_created ON cert_history(created_at);
	`
	if _, err := d.Exec(schema); err != nil {
		return err
	}
	// Post-creation migrations (columns added to tables created above).
	// migration: users.theme
	if _, err := d.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS theme VARCHAR(10) DEFAULT 'dark'`); err != nil {
		return err
	}

	// -- migration: user profile fields
	if _, err := d.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name VARCHAR(100) DEFAULT ''`); err != nil {
		return err
	}
	if _, err := d.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS email VARCHAR(200) DEFAULT ''`); err != nil {
		return err
	}
	if _, err := d.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT false`); err != nil {
		return err
	}
	if _, err := d.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN DEFAULT false`); err != nil {
		return err
	}
	if _, err := d.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret TEXT DEFAULT ''`); err != nil {
		return err
	}
	if _, err := d.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_pending_secret TEXT DEFAULT ''`); err != nil {
		return err
	}
	if _, err := d.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS terminal_hold BOOLEAN NOT NULL DEFAULT false`); err != nil {
		return err
	}
	if _, err := d.Exec(`
		CREATE TABLE IF NOT EXISTS user_recovery_codes (
			id SERIAL PRIMARY KEY,
			user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			code_hash TEXT NOT NULL,
			used_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_recovery_codes_user ON user_recovery_codes(user_id);
		CREATE TABLE IF NOT EXISTS security_settings (
			id INT PRIMARY KEY CHECK (id=1),
			require_2fa VARCHAR(20) NOT NULL DEFAULT ''
		);
	`); err != nil {
		return err
	}

	// Создаём admin если нет пользователей
	var count int
	if err := d.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return err
	}
	adminPwd := os.Getenv("STEPUI_ADMIN_PASSWORD")
	if count == 0 {
		// Seed first admin. Honor STEPUI_ADMIN_PASSWORD if provided,
		// otherwise fall back to the legacy default with a warning.
		if adminPwd == "" {
			adminPwd = defaultAdminPassword
			fmt.Println("[!] STEPUI_ADMIN_PASSWORD not set — seeding admin with default password \"" + defaultAdminPassword + "\"")
		} else {
			if len(adminPwd) > security.MaxPasswordBytes {
				return fmt.Errorf("STEPUI_ADMIN_PASSWORD is longer than %d bytes", security.MaxPasswordBytes)
			}
			fmt.Println("[*] Seeding admin user with password from STEPUI_ADMIN_PASSWORD")
		}
		if _, err := d.Exec(`INSERT INTO users (username,password_hash,role,is_active) VALUES ($1,$2,'admin',true)`,
			"admin", security.HashPassword(adminPwd)); err != nil {
			return err
		}
		fmt.Println("[*] Default admin user is ready (login: admin)")
	}
	if err := RequireOwnAdminPassword(d, adminPwd, defaultAdminPassword); err != nil {
		return err
	}

	for _, stmt := range []string{
		// -- temp_users_migration_v1
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS is_temporary BOOLEAN DEFAULT false`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS temp_note TEXT DEFAULT ''`,
		// Прежние версии после перевыпуска оставляли старую запись активной, хотя
		// её файл уже заменён новым сертификатом.
		`UPDATE certificates c SET status='replaced'
			WHERE c.status='active' AND COALESCE(c.cert_path,'')<>'' AND EXISTS (
				SELECT 1 FROM certificates n
				WHERE n.cert_path=c.cert_path AND n.status='active' AND n.issued_at>c.issued_at)`,
	} {
		if _, err := d.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// ─── Users ────────────────────────────────────────────────────────────────────

const defaultAdminPassword = "Admin123!"

// RequireOwnAdminPassword заставит сменить пароль администраторов, у которых он
// остался от установки: он лежит в .env и credentials.txt. Проверка идёт при каждом
// запуске, поэтому касается и установок, сделанных прежними версиями. Пароль по умолчанию
// знает кто угодно, поэтому с ним ещё и терминал сервера ждёт подтверждения.
func RequireOwnAdminPassword(d *sql.DB, initial ...string) error {
	rows, err := d.Query(`SELECT id,password_hash FROM users WHERE role='admin'`)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := map[int]bool{} // у кого пароль от установки → общеизвестный ли он
	for rows.Next() {
		var id int
		var hash string
		if err := rows.Scan(&id, &hash); err != nil {
			return err
		}
		for _, pw := range initial {
			if pw != "" && security.VerifyPassword(pw, hash) {
				found[id] = pw == defaultAdminPassword
				break
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, public := range found {
		if _, err := d.Exec(`UPDATE users SET must_change_password=true, terminal_hold=terminal_hold OR $2 WHERE id=$1`, id, public); err != nil {
			return err
		}
	}
	return nil
}

func GetUserByUsername(d *sql.DB, username string) (*models.User, error) {
	u := &models.User{}
	err := d.QueryRow(`SELECT id,username,password_hash,role,is_active,created_at,last_login,last_ip,
		COALESCE(totp_enabled,false),COALESCE(totp_secret,''),COALESCE(totp_pending_secret,'')
		FROM users WHERE username=$1`, username).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.IsActive, &u.CreatedAt, &u.LastLogin, &u.LastIP,
			&u.TOTPEnabled, &u.TOTPSecret, &u.TOTPPendingSecret)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

func GetUserByID(d *sql.DB, id int) (*models.User, error) {
	u := &models.User{}
	var displayName, email, theme sql.NullString
	var require2FA string
	err := d.QueryRow(`SELECT id, username, password_hash, role, is_active, created_at, last_login, last_ip,
		COALESCE(display_name,''), COALESCE(email,''), COALESCE(theme,'dark'),
		COALESCE(totp_enabled,false), COALESCE(totp_secret,''), COALESCE(totp_pending_secret,''), expires_at,
		COALESCE((SELECT require_2fa FROM security_settings),''), must_change_password, terminal_hold
		FROM users WHERE id=$1`, id).Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.IsActive,
		&u.CreatedAt, &u.LastLogin, &u.LastIP, &displayName, &email, &theme,
		&u.TOTPEnabled, &u.TOTPSecret, &u.TOTPPendingSecret, &u.ExpiresAt, &require2FA, &u.MustChangePassword, &u.TerminalHold,
	)
	if err != nil {
		return nil, err
	}
	u.MustEnable2FA = require2FA != "" && !u.TOTPEnabled && models.RoleLevel[u.Role] >= models.RoleLevel[require2FA]
	u.DisplayName = displayName.String
	u.Email = email.String
	u.Theme = theme.String
	if u.Theme == "" {
		u.Theme = "dark"
	}
	return u, nil
}

func GetAllUsers(d *sql.DB) ([]*models.User, error) {
	rows, err := d.Query(`SELECT id,username,password_hash,role,is_active,created_at,last_login,last_ip,COALESCE(totp_enabled,false) FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []*models.User
	for rows.Next() {
		u := &models.User{}
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.IsActive, &u.CreatedAt, &u.LastLogin, &u.LastIP, &u.TOTPEnabled); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// CreateUser заводит пользователя с паролем от администратора: при первом входе
// он задаст свой.
func CreateUser(d *sql.DB, username, passwordHash, role string) error {
	_, err := d.Exec(`INSERT INTO users (username,password_hash,role,is_active,must_change_password) VALUES ($1,$2,$3,true,true)`,
		username, passwordHash, role)
	return err
}

// UpdateUserRole меняет роль. Временный пользователь, который стал администратором, меняет и
// выданный пароль, см. CreateTempUser.
func UpdateUserRole(d *sql.DB, id int, role string) error {
	_, err := d.Exec(`UPDATE users SET role=$1, must_change_password = must_change_password
		OR ($3 AND COALESCE(is_temporary, false) AND role IS DISTINCT FROM 'admin') WHERE id=$2`, role, id, role == "admin")
	return err
}

func UpdateUserActive(d *sql.DB, id int, active bool) error {
	_, err := d.Exec(`UPDATE users SET is_active=$1 WHERE id=$2`, active, id)
	return err
}

// UpdateUserPassword записывает пароль, который выбрал сам пользователь.
func UpdateUserPassword(d *sql.DB, id int, hash string) error {
	_, err := d.Exec(`UPDATE users SET password_hash=$1, must_change_password=false WHERE id=$2`, hash, id)
	return err
}

// ResetUserPassword записывает пароль, заданный без знания прежнего: администратором или
// по ссылке из письма. mustChange — владелец должен заменить его при входе. Терминал после
// этого подтверждают на сервере, даже если 2FA осталась прежней: её секрет есть в бэкапе.
func ResetUserPassword(d *sql.DB, id int, hash string, mustChange bool) error {
	_, err := d.Exec(`UPDATE users SET password_hash=$1, must_change_password=$2, terminal_hold=true WHERE id=$3`, hash, mustChange, id)
	return err
}

// RehashUserPassword меняет только способ хранения того же пароля.
func RehashUserPassword(d *sql.DB, id int, hash string) error {
	_, err := d.Exec(`UPDATE users SET password_hash=$1 WHERE id=$2`, hash, id)
	return err
}

func UpdateUserInfo(d *sql.DB, id int, username, displayName, email string) error {
	_, err := d.Exec(`UPDATE users SET username=$1, display_name=$2, email=$3 WHERE id=$4`,
		username, displayName, email, id)
	return err
}

func UpdateUserTheme(d *sql.DB, id int, theme string) error {
	_, err := d.Exec(`UPDATE users SET theme=$1 WHERE id=$2`, theme, id)
	return err
}

func UpdateUserTOTPPending(d *sql.DB, id int, secret string) error {
	_, err := d.Exec(`UPDATE users SET totp_pending_secret=$1 WHERE id=$2`, secret, id)
	return err
}

func EnableUserTOTP(d *sql.DB, id int, secret string) error {
	_, err := d.Exec(`UPDATE users SET totp_enabled=true, totp_secret=$1, totp_pending_secret='' WHERE id=$2`, secret, id)
	return err
}

// ResetUserTOTP снимает 2FA с чужого аккаунта. Терминал закрываем до этого: при сбое между
// запросами он не должен остаться доступным.
func ResetUserTOTP(d *sql.DB, id int) error {
	if _, err := d.Exec(`UPDATE users SET terminal_hold=true WHERE id=$1`, id); err != nil {
		return err
	}
	return DisableUserTOTP(d, id)
}

func DisableUserTOTP(d *sql.DB, id int) error {
	_, err := d.Exec(`UPDATE users SET totp_enabled=false, totp_secret='', totp_pending_secret='' WHERE id=$1`, id)
	if err != nil {
		return err
	}
	_, err = d.Exec(`DELETE FROM user_recovery_codes WHERE user_id=$1`, id)
	return err
}

// GetRequire2FA возвращает младшую роль, для которой 2FA обязательна. Пусто — ни для кого.
func GetRequire2FA(d *sql.DB) (string, error) {
	var role string
	err := d.QueryRow(`SELECT COALESCE((SELECT require_2fa FROM security_settings),'')`).Scan(&role)
	return role, err
}

func SetRequire2FA(d *sql.DB, role string) error {
	_, err := d.Exec(`INSERT INTO security_settings (id,require_2fa) VALUES (1,$1) ON CONFLICT (id) DO UPDATE SET require_2fa=$1`, role)
	return err
}

func ReplaceRecoveryCodes(d *sql.DB, userID int, hashes []string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM user_recovery_codes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	for _, hash := range hashes {
		if _, err := tx.Exec(`INSERT INTO user_recovery_codes (user_id, code_hash) VALUES ($1,$2)`, userID, hash); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UseRecoveryCode гасит код. false — код уже успели использовать.
func UseRecoveryCode(d *sql.DB, codeID int) (bool, error) {
	res, err := d.Exec(`UPDATE user_recovery_codes SET used_at=NOW() WHERE id=$1 AND used_at IS NULL`, codeID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func GetUnusedRecoveryCodes(d *sql.DB, userID int) (map[int]string, error) {
	rows, err := d.Query(`SELECT id, code_hash FROM user_recovery_codes WHERE user_id=$1 AND used_at IS NULL ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]string{}
	for rows.Next() {
		var id int
		var hash string
		if err := rows.Scan(&id, &hash); err == nil {
			out[id] = hash
		}
	}
	return out, rows.Err()
}

func UpdateUserLogin(d *sql.DB, username, ip string) error {
	_, err := d.Exec(`UPDATE users SET last_login=NOW(),last_ip=$1 WHERE username=$2`, ip, username)
	return err
}

// DeleteUser не трогает auth_log: журнал нужен и после удаления, иначе вместе с
// пользователем исчезли бы следы его действий.
func DeleteUser(d *sql.DB, id int) error {
	_, err := d.Exec(`DELETE FROM users WHERE id=$1`, id)
	return err
}

// ─── Auth Log ─────────────────────────────────────────────────────────────────

// LoginEvent отбирает в auth_log настоящие входы: в тот же журнал с success=true
// пишутся выход, аудит действий администратора и сброс пароля.
const LoginEvent = `(success=true AND COALESCE(reason,'') IN ('','` + RecoveryLoginReason + `'))`

// FailedLoginEvent отбирает неудачные входы без отказов в сбросе пароля.
const FailedLoginEvent = `(success=false AND COALESCE(reason,'') NOT LIKE 'Password reset%')`

// RecoveryLoginReason — вход по резервному коду 2FA.
const RecoveryLoginReason = "Login with recovery code"

// LogAuth пишет событие в журнал. Логин приходит из формы как есть, поэтому
// приводим его к виду, который PostgreSQL примет: иначе попытка не запишется.
func LogAuth(d *sql.DB, username, ip string, success bool, reason string) error {
	_, err := d.Exec(`INSERT INTO auth_log (username,ip,success,reason) VALUES ($1,$2,$3,$4)`,
		cleanText(username, 100), cleanText(ip, 45), success, cleanText(reason, 2000))
	return err
}

func cleanText(s string, max int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\x00", "")
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return s
}

func GetAuthLogs(d *sql.DB, search, filter string, page, limit int) ([]*models.AuthLog, int, error) {
	where := "WHERE 1=1"
	args := []interface{}{}
	i := 1
	if search != "" {
		where += fmt.Sprintf(" AND (username ILIKE $%d OR ip ILIKE $%d)", i, i+1)
		args = append(args, "%"+search+"%", "%"+search+"%")
		i += 2
	}
	if filter == "fail" {
		where += fmt.Sprintf(" AND success=$%d", i)
		args = append(args, false)
		i++
	} else if filter == "ok" {
		where += fmt.Sprintf(" AND success=$%d", i)
		args = append(args, true)
		i++
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM auth_log `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	offset := (page - 1) * limit
	rows, err := d.Query(`SELECT id,username,ip,success,COALESCE(reason,''),created_at FROM auth_log `+where+
		fmt.Sprintf(` ORDER BY created_at DESC LIMIT $%d OFFSET $%d`, i, i+1),
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var logs []*models.AuthLog
	for rows.Next() {
		l := &models.AuthLog{}
		rows.Scan(&l.ID, &l.Username, &l.IP, &l.Success, &l.Reason, &l.CreatedAt)
		logs = append(logs, l)
	}
	return logs, total, nil
}

// ownEvents отбирает события самого пользователя. Логин удалённого могли отдать
// новому человеку, поэтому записи старше учётной записи к ней не относятся.
const ownEvents = `username=$1 AND created_at >= COALESCE($2, created_at)`

func GetUserAuthLogs(d *sql.DB, u *models.User, limit int) ([]*models.AuthLog, error) {
	rows, err := d.Query(`SELECT id,username,ip,success,COALESCE(reason,''),created_at FROM auth_log WHERE `+ownEvents+` ORDER BY created_at DESC LIMIT $3`,
		u.Username, u.CreatedAt, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var logs []*models.AuthLog
	for rows.Next() {
		l := &models.AuthLog{}
		rows.Scan(&l.ID, &l.Username, &l.IP, &l.Success, &l.Reason, &l.CreatedAt)
		logs = append(logs, l)
	}
	return logs, nil
}

func GetFailCount(d *sql.DB, u *models.User, since time.Time) int {
	var n int
	d.QueryRow(`SELECT COUNT(*) FROM auth_log WHERE `+ownEvents+` AND `+FailedLoginEvent+` AND created_at>$3`,
		u.Username, u.CreatedAt, since).Scan(&n)
	return n
}

func GetUserLoginStats(d *sql.DB, u *models.User) (ok, fail int, err error) {
	err = d.QueryRow(`SELECT COUNT(*) FILTER (WHERE `+LoginEvent+`), COUNT(*) FILTER (WHERE `+FailedLoginEvent+`)
		FROM auth_log WHERE `+ownEvents, u.Username, u.CreatedAt).Scan(&ok, &fail)
	return
}

func GetAuthStats(d *sql.DB) (ok, fail int) {
	d.QueryRow(`SELECT COUNT(*) FROM auth_log WHERE success=true`).Scan(&ok)
	d.QueryRow(`SELECT COUNT(*) FROM auth_log WHERE success=false`).Scan(&fail)
	return
}

// ─── Certificates ─────────────────────────────────────────────────────────────

// Статусы сертификата в базе. «Истёк» среди них нет: это вычисляется по дате.
const (
	CertActive   = "active"
	CertReplaced = "replaced" // перевыпущен, на диске по его пути лежит новый
	CertRevoked  = "revoked"
)

const certColumns = `id,name,domain,COALESCE(cert_path,''),COALESCE(key_path,''),issued_at,expires_at,` +
	`COALESCE(serial,''),COALESCE(status,''),COALESCE(key_type,''),created_at`

func scanCert(row interface{ Scan(...interface{}) error }) (*models.Certificate, error) {
	c := &models.Certificate{}
	if err := row.Scan(&c.ID, &c.Name, &c.Domain, &c.CertPath, &c.KeyPath, &c.IssuedAt, &c.ExpiresAt,
		&c.Serial, &c.Status, &c.KeyType, &c.CreatedAt); err != nil {
		return nil, err
	}
	return c, nil
}

// getCert возвращает nil без ошибки, если подходящей записи нет.
func getCert(d *sql.DB, where string, args ...interface{}) (*models.Certificate, error) {
	c, err := scanCert(d.QueryRow(`SELECT `+certColumns+` FROM certificates WHERE `+where, args...))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return c, err
}

func GetCerts(d *sql.DB, statusFilter string) ([]*models.Certificate, error) {
	q := `SELECT ` + certColumns + ` FROM certificates`
	var args []interface{}
	if statusFilter != "" {
		q += ` WHERE status=$1`
		args = append(args, statusFilter)
	}
	return queryCerts(d, q+` ORDER BY expires_at ASC`, args...)
}

// GetLiveCertsByPath находит все неотозванные сертификаты, что выпускались по этому пути, срок
// которых ещё не вышел. Заменённые тоже: клиенты им верят.
func GetLiveCertsByPath(d *sql.DB, certPath string) ([]*models.Certificate, error) {
	return queryCerts(d, `SELECT `+certColumns+` FROM certificates WHERE cert_path=$1 AND status<>'revoked' AND expires_at>NOW()`, certPath)
}

func queryCerts(d *sql.DB, q string, args ...interface{}) ([]*models.Certificate, error) {
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var certs []*models.Certificate
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	return certs, rows.Err()
}

func GetCert(d *sql.DB, id int) (*models.Certificate, error) {
	return getCert(d, `id=$1`, id)
}

func GetCertBySerial(d *sql.DB, serial string) (*models.Certificate, error) {
	return getCert(d, `serial=$1`, serial)
}

// GetActiveCertByPath находит действующую запись, которой принадлежит файл.
func GetActiveCertByPath(d *sql.DB, certPath string) (*models.Certificate, error) {
	return getCert(d, `cert_path=$1 AND status='active' ORDER BY id DESC LIMIT 1`, certPath)
}

// InsertCert записывает сертификат, лежащий по c.CertPath. Записи о прежних
// сертификатах из того же файла помечаются заменёнными. Повторный импорт
// отозванного сертификата действующим его не делает.
func InsertCert(d *sql.DB, c *models.Certificate) error {
	_, err := d.Exec(`INSERT INTO certificates (name,domain,cert_path,key_path,issued_at,expires_at,serial,status,key_type)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'active',$8)
		ON CONFLICT (serial) DO UPDATE SET
			name=$1,domain=$2,cert_path=$3,key_path=$4,issued_at=$5,expires_at=$6,key_type=$8,
			status=CASE WHEN certificates.status='revoked' THEN 'revoked' ELSE 'active' END`,
		c.Name, c.Domain, c.CertPath, c.KeyPath, c.IssuedAt, c.ExpiresAt, c.Serial, c.KeyType)
	if err != nil {
		return err
	}
	_, err = d.Exec(`UPDATE certificates SET status='replaced' WHERE cert_path=$1 AND serial<>$2 AND status='active'`,
		c.CertPath, c.Serial)
	return err
}

func UpdateCertStatus(d *sql.DB, id int, status string) error {
	_, err := d.Exec(`UPDATE certificates SET status=$1 WHERE id=$2`, status, id)
	return err
}

// ─── Cert History ─────────────────────────────────────────────────────────────

func InsertHistory(d *sql.DB, action, certName, domain, details, username, role string) error {
	_, err := d.Exec(`INSERT INTO cert_history (action,cert_name,domain,details,username,role) VALUES ($1,$2,$3,$4,$5,$6)`,
		action, certName, domain, details, username, role)
	return err
}

func GetHistory(d *sql.DB, actions []string, cert string, page, limit int) ([]*models.CertHistory, int, error) {
	where := "WHERE 1=1"
	args := []interface{}{}
	i := 1
	if len(actions) > 0 {
		placeholders := make([]string, 0, len(actions))
		for _, a := range actions {
			placeholders = append(placeholders, fmt.Sprintf("$%d", i))
			args = append(args, a)
			i++
		}
		where += " AND action IN (" + strings.Join(placeholders, ",") + ")"
	}
	if cert != "" {
		where += fmt.Sprintf(" AND cert_name=$%d", i)
		args = append(args, cert)
		i++
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM cert_history `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	offset := (page - 1) * limit
	rows, err := d.Query(`SELECT id,action,cert_name,COALESCE(domain,''),COALESCE(details,''),COALESCE(username,''),COALESCE(role,''),created_at FROM cert_history `+where+
		fmt.Sprintf(` ORDER BY created_at DESC LIMIT $%d OFFSET $%d`, i, i+1),
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var list []*models.CertHistory
	for rows.Next() {
		h := &models.CertHistory{}
		if err := rows.Scan(&h.ID, &h.Action, &h.CertName, &h.Domain, &h.Details, &h.Username, &h.Role, &h.CreatedAt); err == nil {
			list = append(list, h)
		}
	}
	return list, total, nil
}

// temp_users_functions_v1
// TempUserRow — строка временного пользователя для списка
type TempUserRow struct {
	ID        int
	Username  string
	Role      string
	IsActive  bool
	ExpiresAt *time.Time
	CreatedAt time.Time
	Note      string
}

// CreateTempUser создаёт временного пользователя (is_temporary=true). Администратор сразу меняет
// выданный пароль: иначе с ним остался бы тот, кто этот пароль выдал.
func CreateTempUser(db *sql.DB, username, passwordHash, role string, expiresAt time.Time, note string) (int, error) {
	var id int
	err := db.QueryRow(`
		INSERT INTO users (username, password_hash, role, is_active, is_temporary, expires_at, temp_note, created_at, must_change_password)
		VALUES ($1, $2, $3, true, true, $4, $5, NOW(), $6)
		RETURNING id
	`, username, passwordHash, role, expiresAt, note, role == "admin").Scan(&id)
	return id, err
}

// ListTempUsers возвращает список временных пользователей (все, и активные, и истёкшие)
func ListTempUsers(db *sql.DB) ([]TempUserRow, error) {
	rows, err := db.Query(`
		SELECT id, username, role, is_active, expires_at, created_at, COALESCE(temp_note, '')
		FROM users
		WHERE is_temporary = true
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TempUserRow
	for rows.Next() {
		var r TempUserRow
		if err := rows.Scan(&r.ID, &r.Username, &r.Role, &r.IsActive, &r.ExpiresAt, &r.CreatedAt, &r.Note); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// ExpireOverdueTempUsers помечает is_active=false для истёкших аккаунтов.
// Возвращает количество заблокированных.
func ExpireOverdueTempUsers(db *sql.DB) (int, error) {
	res, err := db.Exec(`
		UPDATE users
		SET is_active = false
		WHERE is_temporary = true
		  AND is_active = true
		  AND expires_at IS NOT NULL
		  AND expires_at < NOW()
	`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

package models

import "time"

type User struct {
	ID                int
	Username          string
	PasswordHash      string
	Role              string
	IsActive          bool
	CreatedAt         *time.Time
	LastLogin         *time.Time
	LastIP            *string
	DisplayName       string
	Email             string
	Theme             string
	TOTPEnabled       bool
	TOTPSecret        string
	TOTPPendingSecret string
	ExpiresAt         *time.Time // только у временных пользователей
	// MustChangePassword — пароль выдан, а не выбран: до смены никуда не пускаем.
	MustChangePassword bool
	// MustEnable2FA — для роли 2FA обязательна, а она выключена: пускаем только к настройке.
	MustEnable2FA bool
	// TerminalHold — пароль или 2FA сбросил не сам пользователь: терминал снова откроется
	// только после подтверждения на сервере.
	TerminalHold bool
}

// RoleLevel — старшинство ролей: старшей доступно всё, что и младшей.
var RoleLevel = map[string]int{"viewer": 1, "manager": 2, "admin": 3}

type AuthLog struct {
	ID        int
	Username  string
	IP        string
	Success   bool
	Reason    string
	CreatedAt time.Time
}

type Certificate struct {
	ID        int
	Name      string
	Domain    string
	CertPath  string
	KeyPath   string
	IssuedAt  *time.Time
	ExpiresAt *time.Time
	Serial    string
	Status    string
	KeyType   string
	CreatedAt *time.Time
}

type CertHistory struct {
	ID        int
	Action    string
	CertName  string
	Domain    string
	Details   string
	Username  string
	Role      string
	CreatedAt time.Time
}

type FlashMsg struct {
	Type string // "ok" or "err"
	Text string
}

type SessionInfo struct {
	UserID   int
	Username string
	Role     string
	Theme    string
}

type NotificationSettings struct {
	ID              int
	WebhookEnabled  bool
	WebhookURL      string
	NotifyExpiry    bool
	ExpiryDays      int
	NotifyFailures  bool
	NotifyAuthBurst bool
	SMTPEnabled     bool
	SMTPHost        string
	SMTPPort        int
	SMTPSecurity    string
	SMTPUsername    string
	SMTPPassword    string
	SMTPFrom        string
	UpdatedAt       *time.Time
}

type NotificationLog struct {
	ID        int
	EventKey  string
	EventType string
	Severity  string
	Title     string
	Message   string
	Success   bool
	Error     string
	CreatedAt time.Time
}

type PasswordResetToken struct {
	ID        int
	UserID    int
	TokenHash string
	ExpiresAt time.Time
	UsedAt    *time.Time
	CreatedAt time.Time
}

// WinCode — разрешение получить первый сертификат. Действует только для машин из своего списка.
type WinCode struct {
	ID        string
	Secret    string
	CreatedBy string
	ExpiresAt time.Time
}

// WinMachine — машина с Windows, которая сама получает и продлевает сертификат.
type WinMachine struct {
	ID         string
	Name       string // полное имя, оно же имя в сертификате
	ExtraNames string // другие имена и адреса через пробел
	Status     string
	CertHours  int
	RDP        bool   // настроить удалённый рабочий стол
	IISSite    string // сайт IIS, которому нужен HTTPS
	CodeID     string // код, по которому можно получить сертификат; пусто — уже получен
	CodeKey    string // отпечаток ключа, которому по этому коду выдан сертификат
	Serial     string // сертификат, установленный на машине
	CertPEM    string
	NextSerial string // выпущен, но машина ещё не сообщила, что установила его
	NextPEM    string
	ExpiresAt  *time.Time
	LastSeen   *time.Time
	LastIP     string
	OS         string
	LastError  string
}

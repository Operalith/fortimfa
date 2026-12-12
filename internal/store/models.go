package store

import "time"

type User struct {
	ID             string
	Username       string
	DisplayName    string
	Status         string
	SourceID       *string
	SourceType     string
	PasswordHash   *string
	FailedAttempts int
	LockedUntil    *time.Time
	MFAStatus      string
	CreatedAt      time.Time
}

type DirectorySource struct {
	ID                     string
	Name                   string
	Type                   string
	Host                   string
	SecondaryHost          string
	Port                   int
	BaseDN                 string
	BindDN                 string
	BindPasswordCiphertext string
	UserSearchFilter       string
	TLSMode                string
	CACertificatePEM       string
	ConnectTimeoutSeconds  int
	IsActive               bool
	UpdatedAt              time.Time
}

type Admin struct {
	ID           string
	Username     string
	PasswordHash string
	FullName     string
	Role         string
	IsActive     bool
}

type Session struct {
	ID        string
	ActorType string
	ActorID   string
	ExpiresAt time.Time
}

type MFACredential struct {
	Status                  string
	SecretCiphertext        string
	PendingSecretCiphertext string
	Issuer                  string
	LastUsedStep            *int64
}

type Dashboard struct {
	TotalUsers     int
	EnrolledUsers  int
	Unenrolled     int
	ActiveUsers    int
	DisabledUsers  int
	LockedUsers    int
	AuthSuccess24h int
	AuthFailure24h int
}

type AuthEvent struct {
	ID           string
	Username     string
	Source       string
	SecondFactor string
	Result       string
	Reason       string
	SourceIP     string
	RadiusUserIP string
	LatencyMS    int
	CreatedAt    time.Time
}

type AuditEvent struct {
	ID         string
	ActorType  string
	Action     string
	TargetType string
	Result     string
	IPAddress  string
	CreatedAt  time.Time
}

type RadiusClient struct {
	ID                     string
	Name                   string
	IPAddress              string
	Description            string
	SharedSecretCiphertext string
	IsActive               bool
	UpdatedAt              time.Time
}

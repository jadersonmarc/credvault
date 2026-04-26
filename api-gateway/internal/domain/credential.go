package domain

import "time"

type CredentialType string

const (
	CredNR10            CredentialType = "NR10"
	CredNR13            CredentialType = "NR13"
	CredNR35            CredentialType = "NR35"
	CredCNPJActive      CredentialType = "CNPJ_ACTIVE"
	CredFiscalClearance CredentialType = "FISCAL_CLEARANCE"
	CredEnvLicense      CredentialType = "ENV_LICENSE"
	CredASO             CredentialType = "ASO"
)

type CredentialStatus string

const (
	StatusActive  CredentialStatus = "active"
	StatusExpired CredentialStatus = "expired"
	StatusRevoked CredentialStatus = "revoked"
)

type Credential struct {
	ID         string
	Type       CredentialType
	IssuerDID  string
	SubjectDID string
	SubjectID  string
	Claims     map[string]any
	IssuedAt   time.Time
	ExpiresAt  time.Time
	Status     CredentialStatus
}

type VerificationResult struct {
	Valid          bool
	Reason         string
	CredentialType CredentialType
	SubjectDID     string
	ExpiresAt      *time.Time
}

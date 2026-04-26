package service

import (
	"context"

	"github.com/jadersonmarc/credvault/api-gateway/internal/domain"
)

type CredentialService interface {
	Issue(ctx context.Context, req IssueRequest) (*domain.Credential, error)
	Verify(ctx context.Context, vcJSON string) (*domain.VerificationResult, error)
	CreateDID(ctx context.Context, entityID string, method string) (*DIDResult, error)
}

type IssueRequest struct {
	IssuerDID      string                `json:"IssuerDID"`
	SubjectDID     string                `json:"SubjectDID"`
	SubjectID      string                `json:"SubjectID"`
	Type           domain.CredentialType `json:"Type"`
	Claims         map[string]any        `json:"Claims"`
	ExpirationDays int                   `json:"ExpirationDays"`
	IssuerKey      string                `json:"IssuerKey"`
}

type DIDResult struct {
	DID        string `json:"did"`
	Document   string `json:"document"`
	PrivateKey string `json:"private_key"`
}

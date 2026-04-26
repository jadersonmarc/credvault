package service

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jadersonmarc/credvault/api-gateway/internal/domain"
	"github.com/jadersonmarc/credvault/api-gateway/pkg/cryptopb"
)

type credentialService struct {
	crypto cryptopb.CryptoServiceClient
}

func NewCredentialService(crypto cryptopb.CryptoServiceClient) CredentialService {
	return &credentialService{crypto: crypto}
}

func (s *credentialService) Issue(ctx context.Context, req IssueRequest) (*domain.Credential, error) {
	claimsJSON, err := marshalClaims(req.Claims)
	if err != nil {
		return nil, fmt.Errorf("marshal claims: %w", err)
	}

	expiration := time.Now().AddDate(0, 0, req.ExpirationDays).Format(time.RFC3339)

	resp, err := s.crypto.IssueCredential(ctx, &cryptopb.IssueCredentialRequest{
		IssuerDid:      req.IssuerDID,
		SubjectDid:     req.SubjectDID,
		CredentialType: string(req.Type),
		ClaimsJson:     claimsJSON,
		ExpirationDate: expiration,
		IssuerKey:      req.IssuerKey,
	})

	if err != nil {
		return nil, fmt.Errorf("crypto service: %w", err)
	}

	return &domain.Credential{
		ID:         resp.CredentialId,
		Type:       req.Type,
		IssuerDID:  req.IssuerDID,
		SubjectDID: req.SubjectDID,
		SubjectID:  req.SubjectID,
		Claims:     req.Claims,
		IssuedAt:   time.Now(),
		Status:     domain.StatusActive,
	}, nil

}

func (s *credentialService) Verify(ctx context.Context, vcJSON string) (*domain.VerificationResult, error) {
	resp, err := s.crypto.VerifyCredential(ctx, &cryptopb.VerifyCredentialRequest{
		VcJson: vcJSON,
	})

	if err != nil {
		return nil, fmt.Errorf("crypto service: %w", err)
	}

	return &domain.VerificationResult{
		Valid:          resp.Valid,
		Reason:         resp.Reason,
		CredentialType: domain.CredentialType(resp.CredentialType),
		SubjectDID:     resp.SubjectDid,
	}, nil
}

func marshalClaims(claims map[string]any) (string, error) {
	b, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (s *credentialService) CreateDID(ctx context.Context, entityID string, method string) (*DIDResult, error) {
	resp, err := s.crypto.CreateDID(ctx, &cryptopb.CreateDIDRequest{
		EntityId: entityID,
		Method:   method,
	})
	if err != nil {
		return nil, fmt.Errorf("crypto service: %w", err)
	}

	return &DIDResult{
		DID:        resp.Did,
		Document:   resp.Document,
		PrivateKey: resp.PrivateKey,
	}, nil
}

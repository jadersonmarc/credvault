package service_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/jadersonmarc/credvault/api-gateway/internal/domain"
	"github.com/jadersonmarc/credvault/api-gateway/internal/service"
	"github.com/jadersonmarc/credvault/api-gateway/pkg/cryptopb"
	"google.golang.org/grpc"
)

type mockCryptoClient struct {
	issueResp  *cryptopb.IssueCredentialResponse
	verifyResp *cryptopb.VerifyCredentialResponse
	didResp    *cryptopb.CreateDIDResponse
	err        error
}

func (m *mockCryptoClient) IssueCredential(_ context.Context, _ *cryptopb.IssueCredentialRequest, _ ...grpc.CallOption) (*cryptopb.IssueCredentialResponse, error) {
	return m.issueResp, m.err
}

func (m *mockCryptoClient) VerifyCredential(_ context.Context, _ *cryptopb.VerifyCredentialRequest, _ ...grpc.CallOption) (*cryptopb.VerifyCredentialResponse, error) {
	return m.verifyResp, m.err
}

func (m *mockCryptoClient) CreateDID(_ context.Context, _ *cryptopb.CreateDIDRequest, _ ...grpc.CallOption) (*cryptopb.CreateDIDResponse, error) {
	return m.didResp, m.err
}

func TestIssueCredential(t *testing.T) {
	t.Run("returns credential on success", func(t *testing.T) {
		mock := &mockCryptoClient{
			issueResp: &cryptopb.IssueCredentialResponse{
				CredentialId: "cred-123",
				VcJson:       `{"id":"cred-123"}`,
				Proof:        "proof-abc",
			},
		}
		svc := service.NewCredentialService(mock)

		cred, err := svc.Issue(context.Background(), service.IssueRequest{
			IssuerDID:      "did:key:zIssuer",
			SubjectDID:     "did:key:zSubject",
			SubjectID:      "12.345.678/0001-99",
			Type:           domain.CredNR10,
			Claims:         map[string]any{"valid_until": "2026-12-31"},
			ExpirationDays: 365,
			IssuerKey:      "somekey",
		})

		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cred.ID != "cred-123" {
			t.Errorf("expected ID cred-123, got %s", cred.ID)
		}
		if cred.Type != domain.CredNR10 {
			t.Errorf("expected type NR10, got %s", cred.Type)
		}
		if cred.Status != domain.StatusActive {
			t.Errorf("expected status active, got %s", cred.Status)
		}
	})

	t.Run("returns error when crypto service fails", func(t *testing.T) {
		mock := &mockCryptoClient{
			err: fmt.Errorf("crypto unavailable"),
		}
		svc := service.NewCredentialService(mock)

		_, err := svc.Issue(context.Background(), service.IssueRequest{
			IssuerDID: "did:key:zIssuer",
			IssuerKey: "somekey",
			Type:      domain.CredNR10,
		})

		if err == nil {
			t.Error("expected error, got nil")
		}
	})
}

func TestVerifyCredential(t *testing.T) {
	t.Run("returns valid result", func(t *testing.T) {
		mock := &mockCryptoClient{
			verifyResp: &cryptopb.VerifyCredentialResponse{
				Valid:          true,
				CredentialType: "NR10",
				SubjectDid:     "did:key:zSubject",
				ExpirationDate: "2026-12-31",
			},
		}
		svc := service.NewCredentialService(mock)

		result, err := svc.Verify(context.Background(), `{"id":"cred-123"}`)

		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !result.Valid {
			t.Error("expected valid=true")
		}
		if result.CredentialType != domain.CredNR10 {
			t.Errorf("expected NR10, got %s", result.CredentialType)
		}
	})

	t.Run("returns error when crypto service fails", func(t *testing.T) {
		mock := &mockCryptoClient{
			err: fmt.Errorf("crypto unavailable"),
		}
		svc := service.NewCredentialService(mock)

		_, err := svc.Verify(context.Background(), `{"id":"cred-123"}`)

		if err == nil {
			t.Error("expected error, got nil")
		}
	})
}

func TestCreateDID(t *testing.T) {
	t.Run("returns did on success", func(t *testing.T) {
		mock := &mockCryptoClient{
			didResp: &cryptopb.CreateDIDResponse{
				Did:        "did:key:zABC",
				Document:   `{"id":"did:key:zABC"}`,
				PrivateKey: "privkey123",
			},
		}
		svc := service.NewCredentialService(mock)

		result, err := svc.CreateDID(context.Background(), "entity-001", "key")

		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.DID != "did:key:zABC" {
			t.Errorf("expected did:key:zABC, got %s", result.DID)
		}
		if result.PrivateKey != "privkey123" {
			t.Errorf("expected privkey123, got %s", result.PrivateKey)
		}
	})
}

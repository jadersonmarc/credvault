package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/jadersonmarc/credvault/api-gateway/internal/domain"
	"github.com/jadersonmarc/credvault/api-gateway/internal/handler"
	"github.com/jadersonmarc/credvault/api-gateway/internal/service"
)

type mockCredentialService struct {
	issueResp  *domain.Credential
	verifyResp *domain.VerificationResult
	didResp    *service.DIDResult
	err        error
}

func (m *mockCredentialService) Issue(_ context.Context, _ service.IssueRequest) (*domain.Credential, error) {
	return m.issueResp, m.err
}

func (m *mockCredentialService) Verify(_ context.Context, _ string) (*domain.VerificationResult, error) {
	return m.verifyResp, m.err
}

func (m *mockCredentialService) CreateDID(_ context.Context, _ string, _ string) (*service.DIDResult, error) {
	return m.didResp, m.err
}

func setupRouter(h *handler.CredentialHandler) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/v1/credentials", h.Issue)
	r.POST("/v1/credentials/verify", h.Verify)
	r.POST("/v1/dids", h.CreateDID)
	return r
}

func TestIssueHandler(t *testing.T) {
	t.Run("returns 201 on success", func(t *testing.T) {
		mock := &mockCredentialService{
			issueResp: &domain.Credential{
				ID:     "cred-123",
				Type:   domain.CredNR10,
				Status: domain.StatusActive,
			},
		}
		h := handler.NewCredentialHandler(mock)
		r := setupRouter(h)

		body, _ := json.Marshal(service.IssueRequest{
			IssuerDID:      "did:key:zIssuer",
			SubjectDID:     "did:key:zSubject",
			Type:           domain.CredNR10,
			ExpirationDays: 365,
			IssuerKey:      "somekey",
		})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/v1/credentials", bytes.NewBuffer(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusCreated {
			t.Errorf("expected 201, got %d", w.Code)
		}
	})

	t.Run("returns 500 when service fails", func(t *testing.T) {
		mock := &mockCredentialService{
			err: fmt.Errorf("service unavailable"),
		}
		h := handler.NewCredentialHandler(mock)
		r := setupRouter(h)

		body, _ := json.Marshal(service.IssueRequest{
			IssuerDID: "did:key:zIssuer",
			IssuerKey: "somekey",
			Type:      domain.CredNR10,
		})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/v1/credentials", bytes.NewBuffer(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusInternalServerError {
			t.Errorf("expected 500, got %d", w.Code)
		}
	})
}

func TestVerifyHandler(t *testing.T) {
	t.Run("returns 200 on valid credential", func(t *testing.T) {
		mock := &mockCredentialService{
			verifyResp: &domain.VerificationResult{
				Valid:          true,
				CredentialType: domain.CredNR10,
			},
		}
		h := handler.NewCredentialHandler(mock)
		r := setupRouter(h)

		body, _ := json.Marshal(map[string]string{"vc_json": `{"id":"cred-123"}`})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/v1/credentials/verify", bytes.NewBuffer(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("expected 200, got %d", w.Code)
		}
	})
}

func TestCreateDIDHandler(t *testing.T) {
	t.Run("returns 201 with did", func(t *testing.T) {
		mock := &mockCredentialService{
			didResp: &service.DIDResult{
				DID:        "did:key:zABC",
				Document:   `{"id":"did:key:zABC"}`,
				PrivateKey: "privkey123",
			},
		}
		h := handler.NewCredentialHandler(mock)
		r := setupRouter(h)

		body, _ := json.Marshal(map[string]string{
			"entity_id": "entity-001",
			"method":    "key",
		})

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/v1/dids", bytes.NewBuffer(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusCreated {
			t.Errorf("expected 201, got %d", w.Code)
		}
	})
}

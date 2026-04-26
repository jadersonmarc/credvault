# CredVault

Middleware para emissão e verificação de Verifiable Credentials (VCs) em cadeias de fornecedores de indústrias reguladas.

---

## Problema

Empresas contratantes precisam garantir que fornecedores possuem certificações válidas (NR-10, NR-13, NR-35, licenças ambientais, etc).

Hoje isso é feito com:
- PDF
- E-mail
- Planilhas

Problemas:
- Alto custo de auditoria
- Risco jurídico
- Fácil fraude
- Processo lento e manual

---

## Solução

O CredVault permite:

- Emitir credenciais verificáveis criptograficamente
- Provar conformidade sem expor documentos
- Verificar credenciais de forma instantânea

Baseado em:
- DID (Decentralized Identifiers)
- Verifiable Credentials (W3C)

---

## Arquitetura

```
Client → API Gateway (Go :8080) → gRPC → Crypto Service (Rust :50051)
```

### Componentes

- api-gateway  
  REST API em Go (Gin), responsável pela lógica de negócio

- crypto-service  
  Serviço gRPC em Rust (Tonic), responsável por:
  - geração de DID (did:key)
  - assinatura Ed25519

- proto  
  Contratos compartilhados (Protocol Buffers)

---

## Credenciais suportadas

| Tipo              | Descrição                         |
|------------------|---------------------------------|
| NR10             | Segurança em eletricidade       |
| NR13             | Caldeiras e vasos de pressão    |
| NR35             | Trabalho em altura              |
| CNPJ_ACTIVE      | CNPJ ativo                      |
| FISCAL_CLEARANCE | Certidão negativa               |
| ENV_LICENSE      | Licença ambiental               |
| ASO              | Saúde ocupacional               |

---

## Como rodar

### Requisitos

- Go 1.23+
- Rust 1.77+
- protoc
- jq

---

### 1. Subir crypto-service

```bash
cd crypto-service
cargo run
```

---

### 2. Subir api-gateway

```bash
cd api-gateway
go run cmd/server/main.go
```

---

## Exemplo de uso

### 1. Criar DID

```bash
DID_RESPONSE=$(curl -s -X POST http://localhost:8080/v1/dids \
  -H "Content-Type: application/json" \
  -d '{"entity_id": "cert-empresa-001", "method": "key"}')

ISSUER_DID=$(echo $DID_RESPONSE | jq -r '.did')
ISSUER_KEY=$(echo $DID_RESPONSE | jq -r '.private_key')
```

---

### 2. Emitir credencial

```bash
curl -s -X POST http://localhost:8080/v1/credentials \
  -H "Content-Type: application/json" \
  -d "{
    \"IssuerDID\": \"$ISSUER_DID\",
    \"SubjectDID\": \"did:key:zFornecedor\",
    \"SubjectID\": \"12.345.678/0001-99\",
    \"Type\": \"NR10\",
    \"Claims\": {\"valid_until\": \"2026-12-31\"},
    \"ExpirationDays\": 365,
    \"IssuerKey\": \"$ISSUER_KEY\"
  }" | jq .
```

---

### 3. Verificar credencial

```bash
curl -s -X POST http://localhost:8080/v1/credentials/verify \
  -H "Content-Type: application/json" \
  -d '{"vc_json": "<vc_json_aqui>"}' | jq .
```

---

## Testes

```bash
cd api-gateway
go test ./...
```

---

## Stack

- Go (Gin, gRPC)
- Rust (Tonic, ed25519-dalek)
- Protocol Buffers
- DID (did:key)

---

## Roadmap

- [ ] Revogação de credenciais
- [ ] Suporte a did:web
- [ ] Dashboard de auditoria
- [ ] Integração com APIs governamentais

---

## Licença

MIT

---

## Observação

Projeto de portfólio focado em arquitetura, criptografia e sistemas distribuídos.
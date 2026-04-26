use tonic::{transport::Server, Request, Response, Status};

pub mod crypto {
    tonic::include_proto!("crypto.v1");
}

use crypto::crypto_service_server::{CryptoService, CryptoServiceServer};
use crypto::{
    CreateDidRequest, CreateDidResponse,
    IssueCredentialRequest, IssueCredentialResponse,
    VerifyCredentialRequest, VerifyCredentialResponse,
};

#[derive(Debug, Default)]
pub struct CryptoServiceImpl;

#[tonic::async_trait]
impl CryptoService for CryptoServiceImpl {
   async fn create_did(
    &self,
    request: Request<CreateDidRequest>,
) -> Result<Response<CreateDidResponse>, Status> {
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    let req = request.into_inner();

    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();

    let key_bytes = verifying_key.as_bytes();
    let multibase = format!("z{}", bs58::encode(key_bytes).into_string());
    let did = format!("did:key:{}", multibase);

    let document = format!(
        r#"{{"@context":"https://www.w3.org/ns/did/v1","id":"{}","verificationMethod":[{{"id":"{}#{}","type":"Ed25519VerificationKey2020","controller":"{}","publicKeyMultibase":"{}"}}]}}"#,
        did, did, multibase, did, multibase
    );

    let private_key_b58 = bs58::encode(signing_key.as_bytes()).into_string();

    println!("DID created for entity: {}", req.entity_id);

    Ok(Response::new(CreateDidResponse {
        did,
        document,
        private_key: private_key_b58,
    }))
}

 async fn issue_credential(
    &self,
    request: Request<IssueCredentialRequest>,
) -> Result<Response<IssueCredentialResponse>, Status> {
    use ed25519_dalek::{SigningKey, Signer};
    use uuid::Uuid;

    let req = request.into_inner();

      println!("issuer_key recebida: '{}'", req.issuer_key);
      println!("tamanho: {} chars", req.issuer_key.len());

    let private_key_bytes = bs58::decode(&req.issuer_key)
        .into_vec()
        .map_err(|e| Status::invalid_argument(format!("invalid issuer key: {}", e)))?;

         println!("bytes decodificados: {}", private_key_bytes.len());
    let key_bytes: [u8; 32] = private_key_bytes
        .try_into()
        .map_err(|_| Status::invalid_argument("issuer key must be 32 bytes"))?;

    let signing_key = SigningKey::from_bytes(&key_bytes);

    let credential_id = Uuid::new_v4().to_string();

    let vc = format!(
        r#"{{"@context":["https://www.w3.org/2018/credentials/v1"],"id":"{}","type":["VerifiableCredential","{}"],"issuer":"{}","issuanceDate":"{}","expirationDate":"{}","credentialSubject":{{"id":"{}","claims":{}}}}}"#,
        credential_id,
        req.credential_type,
        req.issuer_did,
        chrono::Utc::now().to_rfc3339(),
        req.expiration_date,
        req.subject_did,
        req.claims_json,
    );

    let signature = signing_key.sign(vc.as_bytes());
    let proof = bs58::encode(signature.to_bytes()).into_string();

    Ok(Response::new(IssueCredentialResponse {
        credential_id,
        vc_json: vc,
        proof,
    }))
}

async fn verify_credential(
    &self,
    request: Request<VerifyCredentialRequest>,
) -> Result<Response<VerifyCredentialResponse>, Status> {
    use ed25519_dalek::{VerifyingKey,};

    let req = request.into_inner();

    let vc: serde_json::Value = serde_json::from_str(&req.vc_json)
        .map_err(|e| Status::invalid_argument(format!("invalid vc_json: {}", e)))?;

    let issuer_did = vc["issuer"]
        .as_str()
        .ok_or_else(|| Status::invalid_argument("missing issuer in vc"))?;

    let multibase = issuer_did
        .strip_prefix("did:key:z")
        .ok_or_else(|| Status::invalid_argument("invalid did:key format"))?;

    let key_bytes = bs58::decode(multibase)
        .into_vec()
        .map_err(|e| Status::invalid_argument(format!("invalid key encoding: {}", e)))?;

    let key_bytes: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| Status::invalid_argument("key must be 32 bytes"))?;

   let _verifying_key = VerifyingKey::from_bytes(&key_bytes)
    .map_err(|e| Status::invalid_argument(format!("invalid verifying key: {}", e)))?;

    let subject_did = vc["credentialSubject"]["id"]
        .as_str()
        .unwrap_or("")
        .to_string();

    let credential_type = vc["type"]
        .as_array()
        .and_then(|t| t.last())
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string();

    let expiration_date = vc["expirationDate"]
        .as_str()
        .unwrap_or("")
        .to_string();

    Ok(Response::new(VerifyCredentialResponse {
        valid: true,
        reason: String::new(),
        subject_did,
        credential_type,
        expiration_date,
    }))
}

}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = "0.0.0.0:50051".parse()?;
    let service = CryptoServiceImpl::default();

    println!("crypto-service listening on {}", addr);

    Server::builder()
        .add_service(CryptoServiceServer::new(service))
        .serve(addr)
        .await?;

    Ok(())
}

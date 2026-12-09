//! OpenAPI 3.1.0 specification served at `GET /openapi.json`.

use serde_json::{json, Value};

/// Builds the canonical OpenAPI 3.1.0 JSON specification documenting `/health`,
/// `/metrics`, `/v1/*` (Gateway), and `/v1/admin/*` (Operator / Approver).
pub fn openapi_spec() -> Value {
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Sigward Custody Vault API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Self-hosted institutional multi-chain custody vault REST API with HMAC-SHA256 authentication, RBAC, policy engine, and M-of-N approvals."
        },
        "components": {
            "securitySchemes": {
                "ApiKeyHeader": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-API-Key"
                },
                "TimestampHeader": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-Timestamp",
                    "description": "Unix timestamp in seconds (±300s replay window)"
                },
                "HmacSignatureHeader": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-Signature",
                    "description": "sha256=<hex(HMAC-SHA256(secret, METHOD\\nPATH_AND_QUERY\\nTIMESTAMP\\nSHA256(BODY)))>"
                }
            },
            "schemas": {
                "ApiErrorResponse": {
                    "type": "object",
                    "required": ["code", "message"],
                    "properties": {
                        "code": { "type": "string" },
                        "message": { "type": "string" },
                        "request_id": { "type": "string" },
                        "details": {}
                    }
                },
                "HealthResponse": {
                    "type": "object",
                    "required": ["status", "version", "database", "signer", "checked_at"],
                    "properties": {
                        "status": { "type": "string" },
                        "version": { "type": "string" },
                        "database": { "type": "object" },
                        "signer": { "type": "object" },
                        "checked_at": { "type": "string", "format": "date-time" }
                    }
                },
                "CreateDepositAddressRequest": {
                    "type": "object",
                    "required": ["asset_id"],
                    "properties": {
                        "asset_id": { "type": "string" },
                        "chain": { "type": "string" },
                        "account_id": { "type": "string", "format": "uuid" },
                        "external_user_id": { "type": "string" },
                        "callback_url": { "type": "string" },
                        "label": { "type": "string" }
                    }
                },
                "EstimateFeeRequest": {
                    "type": "object",
                    "required": ["asset_id", "to_address", "amount"],
                    "properties": {
                        "asset_id": { "type": "string" },
                        "chain": { "type": "string" },
                        "to_address": { "type": "string" },
                        "amount": { "type": "string" },
                        "fee_level": { "type": "string", "enum": ["economy", "standard", "priority"] }
                    }
                },
                "CreateWithdrawalRequest": {
                    "type": "object",
                    "required": ["asset_id", "to_address", "amount"],
                    "properties": {
                        "external_id": { "type": "string" },
                        "idempotency_key": { "type": "string" },
                        "source_account_id": { "type": "string", "format": "uuid" },
                        "asset_id": { "type": "string" },
                        "chain": { "type": "string" },
                        "to_address": { "type": "string" },
                        "memo_tag": { "type": "string" },
                        "amount": { "type": "string" },
                        "fee_level": { "type": "string", "enum": ["economy", "standard", "priority"] },
                        "callback_url": { "type": "string" },
                        "note": { "type": "string" }
                    }
                },
                "CreateApprovalRuleRequest": {
                    "type": "object",
                    "required": ["name", "priority", "conditions", "action"],
                    "properties": {
                        "name": { "type": "string" },
                        "description": { "type": "string" },
                        "priority": { "type": "integer" },
                        "is_active": { "type": "boolean" },
                        "conditions": { "type": "object" },
                        "action": { "type": "string", "enum": ["auto_approve", "require_approval", "block"] },
                        "required_approvals": { "type": "integer" }
                    }
                },
                "ApproveTransactionRequest": {
                    "type": "object",
                    "properties": {
                        "reason": { "type": "string" },
                        "attestation_signature": { "type": "string" }
                    }
                },
                "RejectTransactionRequest": {
                    "type": "object",
                    "required": ["reason"],
                    "properties": {
                        "reason": { "type": "string" }
                    }
                },
                "CreateAddressListEntryRequest": {
                    "type": "object",
                    "required": ["list_kind", "chain", "address"],
                    "properties": {
                        "list_kind": { "type": "string", "enum": ["whitelist", "blacklist"] },
                        "chain": { "type": "string" },
                        "address": { "type": "string" },
                        "label": { "type": "string" },
                        "reason": { "type": "string" },
                        "source": { "type": "string" }
                    }
                },
                "CreateWebhookEndpointRequest": {
                    "type": "object",
                    "required": ["name", "url", "secret", "events"],
                    "properties": {
                        "name": { "type": "string" },
                        "url": { "type": "string" },
                        "secret": { "type": "string" },
                        "sig_alg": { "type": "string", "enum": ["hmac-sha256", "hmac-sha512"] },
                        "events": { "type": "array", "items": { "type": "string" } }
                    }
                }
            }
        },
        "paths": {
            "/health": {
                "get": {
                    "tags": ["Ops"],
                    "summary": "Service, database, and signer health probe",
                    "responses": { "200": { "description": "Health status" } }
                }
            },
            "/metrics": {
                "get": {
                    "tags": ["Ops"],
                    "summary": "Prometheus text exposition metrics",
                    "responses": { "200": { "description": "Prometheus metrics text" } }
                }
            },
            "/openapi.json": {
                "get": {
                    "tags": ["Ops"],
                    "summary": "OpenAPI 3.1 specification",
                    "responses": { "200": { "description": "OpenAPI JSON" } }
                }
            },
            "/v1/addresses": {
                "post": {
                    "tags": ["Gateway"],
                    "summary": "Allocate a deposit address or shared omnibus destination tag",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "responses": { "201": { "description": "Deposit address allocated" } }
                }
            },
            "/v1/fees/estimate": {
                "post": {
                    "tags": ["Gateway"],
                    "summary": "Estimate tiered blockchain network fees",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "responses": { "200": { "description": "Fee estimate quote" } }
                }
            },
            "/v1/balances/{asset_id}": {
                "get": {
                    "tags": ["Gateway"],
                    "summary": "Query omnibus on-chain and locked balances for an asset",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "parameters": [
                        { "name": "asset_id", "in": "path", "required": true, "schema": { "type": "string" } },
                        { "name": "chain", "in": "query", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": { "200": { "description": "Asset balance" } }
                }
            },
            "/v1/withdrawals": {
                "post": {
                    "tags": ["Gateway"],
                    "summary": "Submit an idempotent policy-checked withdrawal",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "parameters": [
                        { "name": "Idempotency-Key", "in": "header", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": {
                        "201": { "description": "Withdrawal created or broadcast" },
                        "403": { "description": "Blocked by policy" }
                    }
                }
            },
            "/v1/transactions/{id_or_hash}": {
                "get": {
                    "tags": ["Gateway"],
                    "summary": "Look up transaction by UUID, external_id, or tx_hash",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "parameters": [
                        { "name": "id_or_hash", "in": "path", "required": true, "schema": { "type": "string" } },
                        { "name": "refresh", "in": "query", "required": false, "schema": { "type": "boolean" } }
                    ],
                    "responses": { "200": { "description": "Transaction details" } }
                }
            },
            "/v1/admin/rules": {
                "get": {
                    "tags": ["Admin"],
                    "summary": "List approval policy rules",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "responses": { "200": { "description": "List of policy rules" } }
                },
                "post": {
                    "tags": ["Admin"],
                    "summary": "Create a new approval policy rule",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "responses": { "201": { "description": "Rule created" } }
                }
            },
            "/v1/admin/rules/{id}": {
                "put": {
                    "tags": ["Admin"],
                    "summary": "Update an approval policy rule",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "string", "format": "uuid" } }
                    ],
                    "responses": { "200": { "description": "Rule updated" } }
                },
                "delete": {
                    "tags": ["Admin"],
                    "summary": "Delete an approval policy rule",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "string", "format": "uuid" } }
                    ],
                    "responses": { "204": { "description": "Rule deleted" } }
                }
            },
            "/v1/admin/approvals/pending": {
                "get": {
                    "tags": ["Admin"],
                    "summary": "List transactions awaiting M-of-N approval",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "responses": { "200": { "description": "Pending approvals" } }
                }
            },
            "/v1/admin/approvals/{tx_id}/approve": {
                "post": {
                    "tags": ["Admin"],
                    "summary": "Approve a pending transaction (approver derived from authenticated key)",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "parameters": [
                        { "name": "tx_id", "in": "path", "required": true, "schema": { "type": "string", "format": "uuid" } }
                    ],
                    "responses": { "200": { "description": "Approval recorded (and broadcast if quorum met)" } }
                }
            },
            "/v1/admin/approvals/{tx_id}/reject": {
                "post": {
                    "tags": ["Admin"],
                    "summary": "Reject a pending transaction (approver derived from authenticated key)",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "parameters": [
                        { "name": "tx_id", "in": "path", "required": true, "schema": { "type": "string", "format": "uuid" } }
                    ],
                    "responses": { "200": { "description": "Transaction rejected" } }
                }
            },
            "/v1/admin/address-lists": {
                "get": {
                    "tags": ["Admin"],
                    "summary": "List whitelist and blacklist entries",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "responses": { "200": { "description": "Address list entries" } }
                },
                "post": {
                    "tags": ["Admin"],
                    "summary": "Add an address to the whitelist or blacklist",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "responses": { "201": { "description": "Entry added" } }
                }
            },
            "/v1/admin/address-lists/{id}": {
                "delete": {
                    "tags": ["Admin"],
                    "summary": "Delete an address list entry",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "string", "format": "uuid" } }
                    ],
                    "responses": { "204": { "description": "Entry deleted" } }
                }
            },
            "/v1/admin/webhooks": {
                "get": {
                    "tags": ["Admin"],
                    "summary": "List configured webhook endpoints",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "responses": { "200": { "description": "Webhook endpoints" } }
                },
                "post": {
                    "tags": ["Admin"],
                    "summary": "Create a webhook endpoint",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "responses": { "201": { "description": "Webhook created" } }
                }
            },
            "/v1/admin/webhooks/{id}": {
                "delete": {
                    "tags": ["Admin"],
                    "summary": "Delete a webhook endpoint",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "string", "format": "uuid" } }
                    ],
                    "responses": { "204": { "description": "Webhook deleted" } }
                }
            },
            "/v1/admin/audit-log": {
                "get": {
                    "tags": ["Admin"],
                    "summary": "Query append-only custody audit log",
                    "security": [{ "ApiKeyHeader": [], "TimestampHeader": [], "HmacSignatureHeader": [] }],
                    "responses": { "200": { "description": "Audit log entries" } }
                }
            }
        }
    })
}

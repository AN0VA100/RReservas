-- Auditoría 2026-12: propiedad del correo, recuperación de contraseña y freno por cuenta
-- (A-03, A-04, M-19). Tablas de identidad, globales como `accounts`: sin local que aislar.

CREATE TABLE account_tokens (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (purpose IN ('verify_email','reset_password')),
    -- SHA-256 de un secreto de 256 bits que solo existe en el correo enviado.
    token_hash BYTEA NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_account_tokens_account ON account_tokens (account_id, purpose);
CREATE INDEX idx_account_tokens_expires ON account_tokens (expires_at);

-- Fallos de contraseña por índice ciego del correo, exista o no la cuenta.
CREATE TABLE login_throttles (
    email_bidx BYTEA PRIMARY KEY,
    failures INT NOT NULL CHECK (failures > 0),
    blocked_until TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_login_throttles_updated ON login_throttles (updated_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON account_tokens, login_throttles TO app_runtime;

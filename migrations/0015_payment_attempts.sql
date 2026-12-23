-- Auditoría 2026-12 (A-01, A-02): cada intento de cobro queda registrado antes de entregarlo al
-- navegador, para poder consultarlo si el proceso cae después de capturar el dinero.
CREATE TABLE payment_attempts (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    payment_id UUID NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('mock','mercadopago','webpay')),
    -- `token_ws` de Webpay o identificador del cargo en el proveedor.
    provider_token TEXT NOT NULL,
    amount_clp BIGINT NOT NULL CHECK (amount_clp > 0),
    status TEXT NOT NULL CHECK (status IN
        ('open','committing','settled','superseded','closed','refund_pending','refunded')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, provider, provider_token),
    FOREIGN KEY (tenant_id, payment_id) REFERENCES payments(tenant_id, id)
);
CREATE INDEX idx_attempts_payment ON payment_attempts (tenant_id, payment_id);
-- Un solo intento a la vez puede estar capturando dinero.
CREATE UNIQUE INDEX uq_one_committing_attempt ON payment_attempts (tenant_id, payment_id)
    WHERE status = 'committing';

ALTER TABLE payment_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE payment_attempts FORCE ROW LEVEL SECURITY;
CREATE POLICY attempts_worker ON payment_attempts FOR ALL USING (app.is_worker(tenant_id));
CREATE POLICY attempts_read ON payment_attempts FOR SELECT USING (app.is_manager(tenant_id));
CREATE TRIGGER attempts_guard_columns BEFORE UPDATE ON payment_attempts FOR EACH ROW
    EXECUTE FUNCTION app.guard_columns(
        'id,tenant_id,payment_id,provider,provider_token,amount_clp,created_at');
GRANT SELECT, INSERT, UPDATE ON payment_attempts TO app_runtime;

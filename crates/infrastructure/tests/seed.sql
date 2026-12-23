-- Datos mínimos de dos locales. Siempre dentro de una transacción que termina en ROLLBACK.
INSERT INTO encryption_keys (id, scope_type, scope_id, kek_version, wrapped_dek, algorithm)
VALUES ('00000000-0000-0000-0000-00000000000f', 'guest_booking', gen_random_uuid(), 1, '\x01', 'aes-256-gcm');

INSERT INTO accounts (id, key_id, email_bidx, status)
SELECT ('00000000-0000-0000-0000-0000000000a' || n)::uuid, '00000000-0000-0000-0000-00000000000f',
       decode('0' || n, 'hex'), 'active'
  FROM generate_series(1, 5) n;

-- Local A publicado, local B en borrador.
INSERT INTO tenants (id, slug, name, category, is_published, onboarding_status, location) VALUES
 ('00000000-0000-0000-0000-0000000000aa', 'test-a', 'Estudio A', 'tattoo_studio', true, 'published',
  ST_MakePoint(-70.65, -33.45)::geography),
 ('00000000-0000-0000-0000-0000000000bb', 'test-b', 'Salon B', 'hair_salon', false, 'draft', NULL);

-- A: owner (a1), staff aprobador (a2), staff simple (a3).
INSERT INTO tenant_members (id, tenant_id, account_id, role, can_approve, status) VALUES
 ('00000000-0000-0000-0000-0000000000b1', '00000000-0000-0000-0000-0000000000aa', '00000000-0000-0000-0000-0000000000a1', 'owner', true, 'active'),
 ('00000000-0000-0000-0000-0000000000b2', '00000000-0000-0000-0000-0000000000aa', '00000000-0000-0000-0000-0000000000a2', 'staff', true, 'active'),
 ('00000000-0000-0000-0000-0000000000b3', '00000000-0000-0000-0000-0000000000aa', '00000000-0000-0000-0000-0000000000a3', 'staff', false, 'active');

INSERT INTO customers (id, account_id, key_id) VALUES
 ('00000000-0000-0000-0000-0000000000c1', '00000000-0000-0000-0000-0000000000a4', '00000000-0000-0000-0000-00000000000f');

INSERT INTO resources (id, tenant_id, resource_type, public_name, allocation_mode, assigned_member_id) VALUES
 ('00000000-0000-0000-0000-0000000000d1', '00000000-0000-0000-0000-0000000000aa', 'professional', 'Uno', 'exclusive', '00000000-0000-0000-0000-0000000000b2'),
 ('00000000-0000-0000-0000-0000000000d2', '00000000-0000-0000-0000-0000000000aa', 'professional', 'Dos', 'exclusive', '00000000-0000-0000-0000-0000000000b3'),
 ('00000000-0000-0000-0000-0000000000d9', '00000000-0000-0000-0000-0000000000bb', 'chair', 'Silla', 'exclusive', NULL);

INSERT INTO services (id, tenant_id, name, duration_mode, min_duration_min, max_duration_min, price_clp, deposit_type, deposit_value) VALUES
 ('00000000-0000-0000-0000-0000000000e1', '00000000-0000-0000-0000-0000000000aa', 'Tatuaje', 'fixed', 60, 60, 50000, 'percentage', 30),
 ('00000000-0000-0000-0000-0000000000e9', '00000000-0000-0000-0000-0000000000bb', 'Corte', 'fixed', 30, 30, 10000, 'percentage', 30);

-- f1: confirmada (cliente c1, recurso d1). f2: pendiente de aprobación (d1, tentativa).
-- f3: hold vencido (d2). f9: reserva del local B.
INSERT INTO bookings (id, tenant_id, customer_id, subject_key_id, channel, service_id, requested_start_at,
    requested_end_at, total_price_clp, deposit_amount_clp, amount_due_now_clp, payment_mode, status,
    hold_expires_at, manage_token_hash, idempotency_key)
SELECT ('00000000-0000-0000-0000-0000000000f' || v.n)::uuid, v.tenant::uuid, v.customer::uuid,
       '00000000-0000-0000-0000-00000000000f', 'web', v.service::uuid,
       '2030-01-07 14:00Z'::timestamptz + (v.n || ' days')::interval,
       '2030-01-07 15:00Z'::timestamptz + (v.n || ' days')::interval,
       50000, 15000, 15000, 'deposit', v.status, v.hold, decode('f' || v.n, 'hex'), 'seed-' || v.n
  FROM (VALUES
   (1, '00000000-0000-0000-0000-0000000000aa', '00000000-0000-0000-0000-0000000000c1', '00000000-0000-0000-0000-0000000000e1', 'confirmed', NULL::timestamptz),
   (2, '00000000-0000-0000-0000-0000000000aa', NULL, '00000000-0000-0000-0000-0000000000e1', 'pending_approval', NULL),
   (3, '00000000-0000-0000-0000-0000000000aa', NULL, '00000000-0000-0000-0000-0000000000e1', 'pending_payment', now() - interval '1 minute'),
   (9, '00000000-0000-0000-0000-0000000000bb', NULL, '00000000-0000-0000-0000-0000000000e9', 'confirmed', NULL)
  ) AS v(n, tenant, customer, service, status, hold);

INSERT INTO booking_allocations (id, tenant_id, booking_id, resource_id, allocation_mode, service_range, blocked_range, holds_slot)
SELECT gen_random_uuid(), b.tenant_id, b.id, v.resource::uuid, 'exclusive',
       tstzrange(b.requested_start_at, b.requested_end_at), tstzrange(b.requested_start_at, b.requested_end_at), v.holds
  FROM (VALUES
   ('00000000-0000-0000-0000-0000000000f1', '00000000-0000-0000-0000-0000000000d1', true),
   ('00000000-0000-0000-0000-0000000000f2', '00000000-0000-0000-0000-0000000000d1', false),
   ('00000000-0000-0000-0000-0000000000f3', '00000000-0000-0000-0000-0000000000d2', true),
   ('00000000-0000-0000-0000-0000000000f9', '00000000-0000-0000-0000-0000000000d9', true)
  ) AS v(booking, resource, holds)
  JOIN bookings b ON b.id = v.booking::uuid;

INSERT INTO payments (id, tenant_id, booking_id, provider, payment_type, amount_clp, status, idempotency_key)
VALUES ('00000000-0000-0000-0000-000000000091', '00000000-0000-0000-0000-0000000000aa',
        '00000000-0000-0000-0000-0000000000f1', 'mock', 'deposit', 15000, 'paid', 'seed-pay-1');

INSERT INTO audit_events (id, scope_key, seq_num, actor_type, action, resource_type, prev_hash, entry_hash, created_at)
VALUES (gen_random_uuid(), 'platform', -1, 'system', 'seed', 'test', '\x00', '\x01', now());
INSERT INTO privacy_consents (id, purpose, granted, policy_version, text_sha256, channel, recorded_at)
VALUES (gen_random_uuid(), 'booking_contract', true, 'v1', '\x01', 'web', now());
INSERT INTO booking_consents (id, tenant_id, booking_id, consent_type, document_version, statement_text_sha256, key_id, declared_at)
VALUES (gen_random_uuid(), '00000000-0000-0000-0000-0000000000aa', '00000000-0000-0000-0000-0000000000f1',
        'payment_non_refundable', 'v1', '\x01', '00000000-0000-0000-0000-00000000000f', now());

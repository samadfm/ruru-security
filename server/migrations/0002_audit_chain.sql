-- SPDX-License-Identifier: AGPL-3.0-only
-- T-074: tamper evident audit log (hash chain). Run as ruru_owner after 0001.
--
-- Every audit row gets chain_seq, prev_hash and entry_hash:
--   entry_hash = SHA-256(prev_hash || canonical row text)
-- The chain head lives in audit_chain_head, which ruru_app can not read or
-- write. The trigger locks the head row, so inserts are serialised and the
-- chain has no gaps or forks. Anyone who edits or deletes a row (for example
-- with direct database access) breaks the chain, and ruru_audit_verify()
-- reports the first bad sequence number. Export the head hash regularly to a
-- place the database admin can not change (audit export, T-074 follow up).

BEGIN;

ALTER TABLE audit_log
  ADD COLUMN chain_seq  bigint UNIQUE,
  ADD COLUMN prev_hash  bytea,
  ADD COLUMN entry_hash bytea;

CREATE TABLE audit_chain_head (
  id        boolean PRIMARY KEY DEFAULT true CHECK (id),
  last_seq  bigint NOT NULL,
  last_hash bytea  NOT NULL
);
INSERT INTO audit_chain_head VALUES (true, 0, digest('ruru-audit-chain-v1', 'sha256'));
REVOKE ALL ON audit_chain_head FROM PUBLIC;

CREATE OR REPLACE FUNCTION ruru_audit_canonical(seq bigint, r audit_log) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT concat_ws(E'\x1f',
    seq::text,
    COALESCE(r.tenant_id::text, '-'),
    r.actor, r.action, COALESCE(r.target, '-'),
    r.details::text,
    to_char(r.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
$$;

CREATE OR REPLACE FUNCTION ruru_audit_chain() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  h audit_chain_head%ROWTYPE;
BEGIN
  SELECT * INTO h FROM audit_chain_head WHERE id FOR UPDATE;
  NEW.chain_seq  := h.last_seq + 1;
  NEW.prev_hash  := h.last_hash;
  NEW.entry_hash := digest(h.last_hash || convert_to(ruru_audit_canonical(NEW.chain_seq, NEW), 'UTF8'), 'sha256');
  UPDATE audit_chain_head SET last_seq = NEW.chain_seq, last_hash = NEW.entry_hash WHERE id;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION ruru_audit_chain() FROM PUBLIC;

CREATE TRIGGER audit_chain BEFORE INSERT ON audit_log
  FOR EACH ROW EXECUTE FUNCTION ruru_audit_chain();

-- Verification needs to see every tenant's rows, so it is run by an operator
-- role that bypasses RLS (for example the backup role), never by ruru_app.
-- Returns 0 rows when the chain is intact, otherwise the first broken seq.
CREATE OR REPLACE FUNCTION ruru_audit_verify()
RETURNS TABLE (bad_seq bigint, reason text)
LANGUAGE plpgsql AS $$
DECLARE
  r audit_log%ROWTYPE;
  expect_prev bytea := digest('ruru-audit-chain-v1', 'sha256');
  expect_seq  bigint := 1;
  head audit_chain_head%ROWTYPE;
BEGIN
  FOR r IN SELECT * FROM audit_log ORDER BY chain_seq LOOP
    IF r.chain_seq IS DISTINCT FROM expect_seq THEN
      bad_seq := expect_seq; reason := 'missing row'; RETURN NEXT; RETURN;
    END IF;
    IF r.prev_hash IS DISTINCT FROM expect_prev THEN
      bad_seq := r.chain_seq; reason := 'prev_hash mismatch'; RETURN NEXT; RETURN;
    END IF;
    IF r.entry_hash IS DISTINCT FROM digest(expect_prev || convert_to(ruru_audit_canonical(r.chain_seq, r), 'UTF8'), 'sha256') THEN
      bad_seq := r.chain_seq; reason := 'row content changed'; RETURN NEXT; RETURN;
    END IF;
    expect_prev := r.entry_hash;
    expect_seq  := expect_seq + 1;
  END LOOP;
  SELECT * INTO head FROM audit_chain_head WHERE id;
  IF head.last_seq <> expect_seq - 1 OR head.last_hash <> expect_prev THEN
    bad_seq := expect_seq; reason := 'rows missing at the end or head changed'; RETURN NEXT;
  END IF;
END $$;
REVOKE ALL ON FUNCTION ruru_audit_verify() FROM PUBLIC;

COMMIT;

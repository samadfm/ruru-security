-- SPDX-License-Identifier: AGPL-3.0-only
-- T-071: Irreversible installation.setup_done lock (Gemini review A1).
-- Prevents an attacker or bug from resetting setup_done back to false or
-- deleting the installation singleton row to re-open the setup wizard
-- (mitigating ScreenConnect CVE-2024-1709 class takeover attacks).

BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';

CREATE OR REPLACE FUNCTION ruru_forbid_setup_reset() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.setup_done THEN
      RAISE EXCEPTION 'installation row cannot be deleted once setup_done is true'
        USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;

  IF OLD.setup_done AND NOT NEW.setup_done THEN
    RAISE EXCEPTION 'installation.setup_done is irreversible and cannot be reset to false'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_installation_setup_done_immutable ON installation;
CREATE TRIGGER trg_installation_setup_done_immutable
  BEFORE UPDATE OR DELETE ON installation
  FOR EACH ROW
  EXECUTE FUNCTION ruru_forbid_setup_reset();

COMMIT;

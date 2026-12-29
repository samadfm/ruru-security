-- SPDX-License-Identifier: AGPL-3.0-only
-- Pwned password check settings for login and password set.
-- Mode: "online" (default, k-anonymity via api.pwnedpasswords.com), "offline" (local filter file), "off" (disabled).
-- Offline filter path is optional; required when mode = "offline".
-- CC BY 4.0 attribution for the Pwned Passwords list (https://haveibeenpwned.com/API/v3#PwnedPasswords).

BEGIN;

ALTER TABLE installation
  ADD COLUMN IF NOT EXISTS pwned_password_mode TEXT NOT NULL DEFAULT 'online'
    CHECK (pwned_password_mode IN ('online','offline','off')),
  ADD COLUMN IF NOT EXISTS pwned_password_filter_path TEXT DEFAULT '',
  ADD COLUMN IF NOT EXISTS pwned_password_updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS pwned_password_updated_by UUID REFERENCES admins(id);

GRANT SELECT, UPDATE ON installation TO ruru_app;

COMMIT;
-- SPDX-License-Identifier: AGPL-3.0-only
-- B-056 Item 1: Full Client profile fields, primary/technical/billing
-- contacts, and service fields on tenants (FORCE RLS already active on tenants).

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE tenants
  ADD COLUMN legal_name              text NOT NULL DEFAULT '' CHECK (char_length(legal_name) <= 160),
  ADD COLUMN nzbn                    text NOT NULL DEFAULT '' CHECK (nzbn = '' OR nzbn ~ '^[0-9]{13}$'),
  ADD COLUMN industry                text NOT NULL DEFAULT '' CHECK (char_length(industry) <= 128),
  ADD COLUMN website                 text NOT NULL DEFAULT '' CHECK (char_length(website) <= 254),
  ADD COLUMN address                 text NOT NULL DEFAULT '' CHECK (char_length(address) <= 300),
  ADD COLUMN phone                   text NOT NULL DEFAULT '' CHECK (char_length(phone) <= 40),
  ADD COLUMN timezone                text NOT NULL DEFAULT 'Pacific/Auckland' CHECK (char_length(timezone) BETWEEN 1 AND 64),
  ADD COLUMN contact_role            text NOT NULL DEFAULT '' CHECK (char_length(contact_role) <= 128),
  ADD COLUMN contact_phone           text NOT NULL DEFAULT '' CHECK (char_length(contact_phone) <= 40),
  ADD COLUMN technical_contact_name  text NOT NULL DEFAULT '' CHECK (char_length(technical_contact_name) <= 128),
  ADD COLUMN technical_contact_role  text NOT NULL DEFAULT '' CHECK (char_length(technical_contact_role) <= 128),
  ADD COLUMN technical_contact_email text NOT NULL DEFAULT '' CHECK (char_length(technical_contact_email) <= 254),
  ADD COLUMN technical_contact_phone text NOT NULL DEFAULT '' CHECK (char_length(technical_contact_phone) <= 40),
  ADD COLUMN billing_contact_name    text NOT NULL DEFAULT '' CHECK (char_length(billing_contact_name) <= 128),
  ADD COLUMN billing_contact_role    text NOT NULL DEFAULT '' CHECK (char_length(billing_contact_role) <= 128),
  ADD COLUMN billing_contact_email   text NOT NULL DEFAULT '' CHECK (char_length(billing_contact_email) <= 254),
  ADD COLUMN billing_contact_phone   text NOT NULL DEFAULT '' CHECK (char_length(billing_contact_phone) <= 40),
  ADD COLUMN device_limit            integer NOT NULL DEFAULT 0 CHECK (device_limit BETWEEN 0 AND 100000),
  ADD COLUMN service_start_date      date,
  ADD COLUMN tags                    text[] NOT NULL DEFAULT ARRAY[]::text[] CHECK (cardinality(tags) <= 32);

COMMIT;

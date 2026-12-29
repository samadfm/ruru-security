// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/serverdb"
)

// PgStore is the PostgreSQL implementation of Store (task T-063d / HIGH #2).
// Every operation runs inside serverdb.InInstallation so installation-level
// auth tables survive restarts and enforce single-use invariants atomically.
type PgStore struct {
	DB *serverdb.DB
}

// NewPgStore creates a PostgreSQL-backed auth Store.
func NewPgStore(db *serverdb.DB) *PgStore {
	return &PgStore{DB: db}
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func loadAdminLocked(ctx context.Context, tx pgx.Tx, query string, arg any) (*Admin, error) {
	var (
		a          Admin
		roleStr    string
		disabledAt *time.Time
		sessVer    int64
	)
	err := tx.QueryRow(ctx, query, arg).Scan(
		&a.ID, &a.Email, &a.DisplayName, &a.PasswordHash,
		&roleStr, &a.TenantIDs, &sessVer, &disabledAt,
		&a.MustReenrolMFA, &a.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAdminNotFound
		}
		return nil, err
	}
	a.Role = Role(roleStr)
	a.Disabled = disabledAt != nil
	if sessVer < 1 {
		sessVer = 1
	}
	a.SessionVersion = uint64(sessVer)

	rows, err := tx.Query(ctx, `
		SELECT credential_id, public_key, alg
		  FROM admin_mfa
		 WHERE admin_id = $1 AND kind = 'webauthn'
		 ORDER BY created_at ASC`, a.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var credID, pubKey []byte
		var alg int
		if err := rows.Scan(&credID, &pubKey, &alg); err != nil {
			return nil, err
		}
		a.Passkeys = append(a.Passkeys, approval.Key{
			AdminID:      a.ID,
			CredentialID: credID,
			Alg:          alg,
			PublicKey:    pubKey,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Load sealed TOTP record if migration 0006 is applied (gracefully ignored before 0006).
	_, _ = tx.Exec(ctx, `SAVEPOINT ruru_load_totp`)
	var sealed []byte
	var lastStep int64
	totpErr := tx.QueryRow(ctx, `
		SELECT totp_secret_enc, totp_last_step
		  FROM admin_mfa
		 WHERE admin_id = $1 AND kind = 'totp' AND totp_secret_enc IS NOT NULL
		 ORDER BY created_at DESC LIMIT 1`, a.ID).Scan(&sealed, &lastStep)
	if totpErr == nil && len(sealed) > 0 {
		a.TOTPEnabled = true
		a.TOTPSecretEnc = sealed
		a.TOTPLastStep = lastStep
	} else if totpErr != nil && !errors.Is(totpErr, pgx.ErrNoRows) {
		_, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT ruru_load_totp`)
	}
	_, _ = tx.Exec(ctx, `RELEASE SAVEPOINT ruru_load_totp`)

	// Load per-Client memberships from admin_roles + oidc_subject_key (migration 0007).
	_, _ = tx.Exec(ctx, `SAVEPOINT ruru_load_roles`)
	roleRows, roleErr := tx.Query(ctx, `SELECT tenant_id::text, role FROM admin_roles WHERE admin_id = $1::uuid`, a.ID)
	if roleErr == nil {
		defer roleRows.Close()
		tr := make(map[string]Role)
		for roleRows.Next() {
			var tid, rStr string
			if scanErr := roleRows.Scan(&tid, &rStr); scanErr == nil && tid != "" {
				tr[tid] = Role(rStr)
			}
		}
		if len(tr) > 0 {
			a.TenantRoles = tr
			a.TenantIDs = a.AccessibleTenantIDs()
		}
	} else {
		_, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT ruru_load_roles`)
	}
	_, _ = tx.Exec(ctx, `RELEASE SAVEPOINT ruru_load_roles`)

	_, _ = tx.Exec(ctx, `SAVEPOINT ruru_load_oidc_sub`)
	var subKey *string
	if subErr := tx.QueryRow(ctx, `SELECT oidc_subject_key FROM admins WHERE id = $1::uuid`, a.ID).Scan(&subKey); subErr == nil && subKey != nil {
		a.OIDCSubjectKey = *subKey
	} else if subErr != nil && !errors.Is(subErr, pgx.ErrNoRows) {
		_, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT ruru_load_oidc_sub`)
	}
	_, _ = tx.Exec(ctx, `RELEASE SAVEPOINT ruru_load_oidc_sub`)
	return &a, nil
}

const selectAdminCols = `
	SELECT id::text, email, display_name, password_hash,
	       role, tenant_ids, session_version, disabled_at,
	       must_reenrol_mfa, created_at
	  FROM admins`

// CreateOwner inserts the single installation Owner, passkeys, and hashed
// single-use recovery codes inside one atomic transaction.
func (s *PgStore) CreateOwner(ctx context.Context, owner *Admin) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM admins WHERE is_owner = true)`).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrOwnerAlreadyExists
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO admins (id, email, display_name, password_hash, is_owner, role, tenant_ids, session_version, must_reenrol_mfa, created_at)
			VALUES ($1::uuid, $2, $3, $4, true, 'owner', ARRAY[]::text[], $5, false, $6)`,
			owner.ID, owner.Email, owner.DisplayName, owner.PasswordHash, safeSessionVersionInt64(owner.SessionVersion), owner.CreatedAt,
		)
		if err != nil {
			if isUniqueViolation(err) {
				return ErrOwnerAlreadyExists
			}
			return err
		}
		for _, k := range owner.Passkeys {
			if _, err := tx.Exec(ctx, `
				INSERT INTO admin_mfa (admin_id, kind, credential_id, public_key, alg, created_at)
				VALUES ($1::uuid, 'webauthn', $2, $3, $4, $5)`,
				owner.ID, k.CredentialID, k.PublicKey, k.Alg, owner.CreatedAt,
			); err != nil {
				return err
			}
		}
		for _, h := range owner.RecoveryCodeHashes {
			if len(h) != sha256.Size {
				return fmt.Errorf("auth: invalid recovery code hash length %d", len(h))
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO admin_recovery_codes (admin_id, code_hash, created_at)
				VALUES ($1::uuid, $2, $3)`,
				owner.ID, h, owner.CreatedAt,
			); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetAdminByID fetches an admin and their registered WebAuthn passkeys.
func (s *PgStore) GetAdminByID(ctx context.Context, id string) (*Admin, error) {
	var out *Admin
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		a, err := loadAdminLocked(ctx, tx, selectAdminCols+` WHERE id = $1::uuid`, id)
		if err != nil {
			return err
		}
		out = a
		return nil
	})
	return out, err
}

// GetAdminByEmail fetches an admin by normalized email.
func (s *PgStore) GetAdminByEmail(ctx context.Context, email string) (*Admin, error) {
	var out *Admin
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		a, err := loadAdminLocked(ctx, tx, selectAdminCols+` WHERE email = $1`, email)
		if err != nil {
			return err
		}
		out = a
		return nil
	})
	return out, err
}

// GetAdminByOIDCSubjectKey fetches an admin by their OIDC subject key.
func (s *PgStore) GetAdminByOIDCSubjectKey(ctx context.Context, subjectKey string) (*Admin, error) {
	var out *Admin
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `SELECT id::text FROM admins WHERE oidc_subject_key = $1 AND disabled_at IS NULL`, subjectKey).Scan(&id)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrAdminNotFound
			}
			return err
		}
		a, err := loadAdminLocked(ctx, tx, selectAdminCols+` WHERE id = $1::uuid`, id)
		if err != nil {
			return err
		}
		out = a
		return nil
	})
	return out, err
}

// UpdateAdminRole updates role/tenants and atomically bumps session_version.
func (s *PgStore) UpdateAdminRole(ctx context.Context, targetID string, newRole Role, newTenantIDs []string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		if !newRole.Valid() || newRole == RoleOwner {
			return ErrForbidden
		}
		tenants := newTenantIDs
		if tenants == nil {
			tenants = []string{}
		}
		if newRole == RoleMSPAdmin || newRole == RoleMSPReadOnly {
			// MSP Admin and MSP Read Only: set role, clear admin_roles, clear tenant_ids
			_, err := tx.Exec(ctx, `
				UPDATE admins
				   SET role = $2, tenant_ids = ARRAY[]::text[], session_version = session_version + 1
				 WHERE id = $1::uuid`,
				targetID, string(newRole),
			)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `DELETE FROM admin_roles WHERE admin_id = $1::uuid`, targetID)
			return err
		}
		if newRole == RoleTechnician {
			// Technician: set role, clear admin_roles (or keep client roles if modelled in tenant_ids), set tenant_ids
			_, err := tx.Exec(ctx, `
				UPDATE admins
				   SET role = 'technician', tenant_ids = $2, session_version = session_version + 1
				 WHERE id = $1::uuid`,
				targetID, tenants,
			)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `DELETE FROM admin_roles WHERE admin_id = $1::uuid`, targetID)
			return err
		}
		// Client roles: require tenant assignments, set role to 'none', update admin_roles
		if len(tenants) == 0 {
			return ErrForbidden
		}
		_, err := tx.Exec(ctx, `
			UPDATE admins
			   SET role = 'none', tenant_ids = $2, session_version = session_version + 1
			 WHERE id = $1::uuid`,
			targetID, tenants,
		)
		if err != nil {
			return err
		}
		// Replace admin_roles rows for targetID
		_, err = tx.Exec(ctx, `DELETE FROM admin_roles WHERE admin_id = $1::uuid`, targetID)
		if err != nil {
			return err
		}
		for _, tid := range tenants {
			if tid == "" {
				continue
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO admin_roles (admin_id, tenant_id, role)
				VALUES ($1::uuid, $2::uuid, $3)`,
				targetID, tid, string(newRole),
			); err != nil {
				return err
			}
		}
		return nil
	})
}

// DisableAdmin sets disabled_at and bumps session_version so sessions die immediately.
func (s *PgStore) DisableAdmin(ctx context.Context, targetID string, disabledAt time.Time) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE admins
			   SET disabled_at = $2, session_version = session_version + 1
			 WHERE id = $1::uuid`,
			targetID, disabledAt,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrAdminNotFound
		}
		return nil
	})
}

// ResetAdminMFA deletes registered passkeys, TOTP secrets, and recovery codes,
// forces re-enrollment, and bumps session_version so every active cookie dies immediately.
func (s *PgStore) ResetAdminMFA(ctx context.Context, targetID string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE admins
			   SET must_reenrol_mfa = true, session_version = session_version + 1
			 WHERE id = $1::uuid`,
			targetID,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrAdminNotFound
		}
		if _, err := tx.Exec(ctx, `DELETE FROM admin_mfa WHERE admin_id = $1::uuid`, targetID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM admin_recovery_codes WHERE admin_id = $1::uuid`, targetID)
		return err
	})
}

// SetAdminTOTP stores a sealed TOTP secret in admin_mfa atomically.
func (s *PgStore) SetAdminTOTP(ctx context.Context, adminID string, sealedSecret []byte, initialStep int64) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM admin_mfa WHERE admin_id = $1::uuid AND kind = 'totp'`, adminID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO admin_mfa (admin_id, kind, totp_secret_enc, totp_last_step, created_at)
			VALUES ($1::uuid, 'totp', $2, $3, now())`,
			adminID, sealedSecret, initialStep,
		); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE admins SET must_reenrol_mfa = false WHERE id = $1::uuid`, adminID)
		return err
	})
}

// AdvanceTOTPStepAtomic atomically advances totp_last_step only when newStep > stored step.
func (s *PgStore) AdvanceTOTPStepAtomic(ctx context.Context, adminID string, newStep int64) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE admin_mfa
			   SET totp_last_step = $2
			 WHERE admin_id = $1::uuid AND kind = 'totp' AND totp_last_step < $2`,
			adminID, newStep,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrTOTPInvalid
		}
		return nil
	})
}

// SetAdminPasswordHash updates admins.password_hash without bumping session_version.
// Used for transparent pepper rehashes in upgradeAdminPasswordHash.
func (s *PgStore) SetAdminPasswordHash(ctx context.Context, adminID, passwordHash string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE admins SET password_hash = $2 WHERE id = $1::uuid`, adminID, passwordHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrAdminNotFound
		}
		return nil
	})
}

// SetAdminPasswordHashAndBumpVersion updates admins.password_hash and bumps session_version.
// Used when the user explicitly changes their password (SetOrChangePassword).
func (s *PgStore) SetAdminPasswordHashAndBumpVersion(ctx context.Context, adminID, passwordHash string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE admins SET password_hash = $2, session_version = session_version + 1 WHERE id = $1::uuid`, adminID, passwordHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrAdminNotFound
		}
		return nil
	})
}

// AddAdminPasskey inserts an additional WebAuthn passkey row in admin_mfa (B-001).
func (s *PgStore) AddAdminPasskey(ctx context.Context, adminID string, key approval.Key, createdAt time.Time) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO admin_mfa (admin_id, kind, credential_id, public_key, alg, created_at)
			VALUES ($1::uuid, 'webauthn', $2, $3, $4, $5)`,
			adminID, key.CredentialID, key.PublicKey, key.Alg, createdAt,
		); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE admins SET must_reenrol_mfa = false WHERE id = $1::uuid`, adminID)
		return err
	})
}

// RemoveAdminPasskey deletes 1 WebAuthn credential row for adminID (B-001).
func (s *PgStore) RemoveAdminPasskey(ctx context.Context, adminID string, credentialID []byte) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			DELETE FROM admin_mfa
			 WHERE admin_id = $1::uuid AND kind = 'webauthn' AND credential_id = $2`,
			adminID, credentialID,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrPasskeyRequired
		}
		return nil
	})
}

// DisableAdminTOTP deletes the admin's TOTP row from admin_mfa (B-001).
func (s *PgStore) DisableAdminTOTP(ctx context.Context, adminID string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM admin_mfa WHERE admin_id = $1::uuid AND kind = 'totp'`, adminID)
		return err
	})
}

// CountUnusedRecoveryCodes returns the number of unused recovery codes for adminID (B-001).
func (s *PgStore) CountUnusedRecoveryCodes(ctx context.Context, adminID string) (int, error) {
	var count int
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT count(*) FROM admin_recovery_codes
			 WHERE admin_id = $1::uuid AND used_at IS NULL`, adminID).Scan(&count)
	})
	return count, err
}

// ReplaceRecoveryCodes deletes old recovery codes and inserts a fresh set atomically (B-001).
func (s *PgStore) ReplaceRecoveryCodes(ctx context.Context, adminID string, codeHashes [][]byte, createdAt time.Time) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM admin_recovery_codes WHERE admin_id = $1::uuid`, adminID); err != nil {
			return err
		}
		for _, h := range codeHashes {
			if len(h) != sha256.Size {
				return fmt.Errorf("auth: invalid recovery code hash length %d", len(h))
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO admin_recovery_codes (admin_id, code_hash, created_at)
				VALUES ($1::uuid, $2, $3)`,
				adminID, h, createdAt,
			); err != nil {
				return err
			}
		}
		return nil
	})
}

// ConsumeRecoveryCodeAndAddPasskey atomically burns 1 unused recovery code hash,
// inserts the new WebAuthn passkey, and increments session_version.
func (s *PgStore) ConsumeRecoveryCodeAndAddPasskey(ctx context.Context, adminID string, codeHash []byte, newKey approval.Key, usedAt time.Time) (*Admin, error) {
	var out *Admin
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE admin_recovery_codes
			   SET used_at = $3
			 WHERE admin_id = $1::uuid AND code_hash = $2 AND used_at IS NULL`,
			adminID, codeHash, usedAt,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrRecoveryInvalid
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO admin_mfa (admin_id, kind, credential_id, public_key, alg, created_at)
			VALUES ($1::uuid, 'webauthn', $2, $3, $4, $5)`,
			adminID, newKey.CredentialID, newKey.PublicKey, newKey.Alg, usedAt,
		); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE admins SET session_version = session_version + 1, must_reenrol_mfa = false WHERE id = $1::uuid`,
			adminID,
		); err != nil {
			return err
		}
		a, err := loadAdminLocked(ctx, tx, selectAdminCols+` WHERE id = $1::uuid`, adminID)
		if err != nil {
			return err
		}
		out = a
		return nil
	})
	return out, err
}

// BumpSessionVersion increments session_version so every active session terminates.
func (s *PgStore) BumpSessionVersion(ctx context.Context, adminID string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE admins SET session_version = session_version + 1 WHERE id = $1::uuid`,
			adminID,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrAdminNotFound
		}
		return nil
	})
}

// CreateInvite stores a single-use hashed invite.
func (s *PgStore) CreateInvite(ctx context.Context, inv *Invite) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tenants := inv.TenantIDs
		if tenants == nil {
			tenants = []string{}
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO admin_invites (id, email, role, tenant_ids, token_hash, invited_by, created_at, expires_at)
			VALUES ($1::uuid, $2, $3, $4, $5, $6::uuid, $7, $8)`,
			inv.ID, inv.Email, string(inv.Role), tenants, inv.TokenHash, inv.InvitedBy, inv.CreatedAt, inv.ExpiresAt,
		)
		return err
	})
}

// ListClientUsers returns non-MSP admins holding a membership in clientID,
// enforced by PostgreSQL FORCE ROW LEVEL SECURITY on admin_roles via InTenants.
func (s *PgStore) ListClientUsers(ctx context.Context, clientID string) ([]*Admin, error) {
	out := []*Admin{}
	err := s.DB.InTenants(ctx, []string{clientID}, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT a.id::text, a.email, a.display_name, a.role,
			       a.tenant_ids, a.session_version, a.disabled_at, a.must_reenrol_mfa, a.created_at,
			       ar.role
			  FROM admin_roles ar
			  JOIN admins a ON a.id = ar.admin_id
			 WHERE ar.tenant_id = $1::uuid
			   AND a.is_owner = false
			   AND a.role = 'none'
			 ORDER BY a.created_at ASC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				a          Admin
				admRole    string
				tenantRole string
				disabledAt *time.Time
				sessVer    int64
			)
			if err := rows.Scan(
				&a.ID, &a.Email, &a.DisplayName, &admRole,
				&a.TenantIDs, &sessVer, &disabledAt, &a.MustReenrolMFA, &a.CreatedAt,
				&tenantRole,
			); err != nil {
				return err
			}
			a.Role = Role(admRole)
			a.Disabled = disabledAt != nil
			if sessVer < 1 {
				sessVer = 1
			}
			a.SessionVersion = uint64(sessVer)
			a.TenantRoles = map[string]Role{clientID: Role(tenantRole)}
			a.TenantIDs = []string{clientID}
			out = append(out, &a)
		}
		return rows.Err()
	})
	return out, err
}

// CreateClientUser inserts a new client-scoped local user into admins and admin_roles.
func (s *PgStore) CreateClientUser(ctx context.Context, adm *Admin, clientID string, role Role) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var disabledAt *time.Time
		if adm.Disabled {
			now := adm.CreatedAt
			disabledAt = &now
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO admins (id, email, display_name, password_hash, is_owner, role, tenant_ids, session_version, must_reenrol_mfa, disabled_at, created_at)
			VALUES ($1::uuid, $2, $3, $4, false, 'none', $5, $6, false, $7, $8)`,
			adm.ID, adm.Email, adm.DisplayName, adm.PasswordHash, []string{clientID},
			safeSessionVersionInt64(adm.SessionVersion), disabledAt, adm.CreatedAt,
		); err != nil {
			if isUniqueViolation(err) {
				return ErrEmailAlreadyExists
			}
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO admin_roles (admin_id, tenant_id, role)
			VALUES ($1::uuid, $2::uuid, $3)`,
			adm.ID, clientID, string(role),
		); err != nil {
			return err
		}
		return nil
	})
}

// ListAdmins returns all installation admins ordered by creation time.
func (s *PgStore) ListAdmins(ctx context.Context) ([]*Admin, error) {
	out := []*Admin{}
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, selectAdminCols+` ORDER BY created_at ASC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				a          Admin
				roleStr    string
				disabledAt *time.Time
				sessVer    int64
			)
			if err := rows.Scan(
				&a.ID, &a.Email, &a.DisplayName, &a.PasswordHash,
				&roleStr, &a.TenantIDs, &sessVer, &disabledAt,
				&a.MustReenrolMFA, &a.CreatedAt,
			); err != nil {
				return err
			}
			a.Role = Role(roleStr)
			a.Disabled = disabledAt != nil
			if sessVer < 1 {
				sessVer = 1
			}
			a.SessionVersion = uint64(sessVer)
			a.PasswordHash = ""
			out = append(out, &a)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		// Load admin_roles for all returned admins
		for _, a := range out {
			roleRows, roleErr := tx.Query(ctx, `SELECT tenant_id::text, role FROM admin_roles WHERE admin_id = $1::uuid`, a.ID)
			if roleErr == nil {
				defer roleRows.Close()
				tr := make(map[string]Role)
				for roleRows.Next() {
					var tid, rStr string
					if scanErr := roleRows.Scan(&tid, &rStr); scanErr == nil && tid != "" {
						tr[tid] = Role(rStr)
					}
				}
				if len(tr) > 0 {
					a.TenantRoles = tr
					a.TenantIDs = a.AccessibleTenantIDs()
				}
			}
		}
		return nil
	})
	return out, err
}

// ListInvites returns recent and pending invites without exposing token_hash.
func (s *PgStore) ListInvites(ctx context.Context) ([]*Invite, error) {
	out := []*Invite{}
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, email, role, tenant_ids, invited_by::text, created_at, expires_at, used_at
			  FROM admin_invites
			 ORDER BY created_at DESC
			 LIMIT 200`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				inv     Invite
				roleStr string
			)
			if err := rows.Scan(
				&inv.ID, &inv.Email, &roleStr, &inv.TenantIDs,
				&inv.InvitedBy, &inv.CreatedAt, &inv.ExpiresAt, &inv.UsedAt,
			); err != nil {
				return err
			}
			inv.Role = Role(roleStr)
			inv.Scope, inv.ClientID = inv.EffectiveScope()
			out = append(out, &inv)
		}
		return rows.Err()
	})
	return out, err
}

// RevokeInvite deletes a pending unused invite by ID.
func (s *PgStore) RevokeInvite(ctx context.Context, inviteID string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM admin_invites WHERE id = $1::uuid AND used_at IS NULL`, inviteID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrInvalidInvite
		}
		return nil
	})
}

// GetInviteByTokenHash fetches an invite by its SHA-256 token hash.
func (s *PgStore) GetInviteByTokenHash(ctx context.Context, tokenHash []byte) (*Invite, error) {
	var out *Invite
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var (
			inv     Invite
			roleStr string
		)
		err := tx.QueryRow(ctx, `
			SELECT id::text, email, role, tenant_ids, token_hash, invited_by::text, created_at, expires_at, used_at
			  FROM admin_invites
			 WHERE token_hash = $1`, tokenHash).Scan(
			&inv.ID, &inv.Email, &roleStr, &inv.TenantIDs, &inv.TokenHash,
			&inv.InvitedBy, &inv.CreatedAt, &inv.ExpiresAt, &inv.UsedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrInvalidInvite
			}
			return err
		}
		inv.Role = Role(roleStr)
		inv.Scope, inv.ClientID = inv.EffectiveScope()
		out = &inv
		return nil
	})
	return out, err
}

// AcceptInviteAtomic consumes the invite token and inserts the new admin and
// passkey in one atomic transaction.
func (s *PgStore) AcceptInviteAtomic(ctx context.Context, tokenHash []byte, usedAt time.Time, adm *Admin) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE admin_invites
			   SET used_at = $2
			 WHERE token_hash = $1 AND used_at IS NULL AND expires_at > $2`,
			tokenHash, usedAt,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalidInvite
		}
		tenants := adm.AccessibleTenantIDs()
		if tenants == nil {
			tenants = []string{}
		}
		installRole := adm.Role
		if installRole != RoleOwner && installRole != RoleMSPAdmin && installRole != RoleTechnician && installRole != RoleMSPReadOnly {
			installRole = RoleNone
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO admins (id, email, display_name, password_hash, is_owner, role, tenant_ids, session_version, must_reenrol_mfa, created_at)
			VALUES ($1::uuid, $2, $3, $4, false, $5, $6, $7, false, $8)`,
			adm.ID, adm.Email, adm.DisplayName, adm.PasswordHash, string(installRole), tenants,
			safeSessionVersionInt64(adm.SessionVersion), adm.CreatedAt,
		); err != nil {
			if isUniqueViolation(err) {
				return ErrInvalidInvite
			}
			return err
		}
		if adm.OIDCSubjectKey != "" {
			_, _ = tx.Exec(ctx, `SAVEPOINT ruru_set_oidc_sub`)
			if _, sErr := tx.Exec(ctx, `UPDATE admins SET oidc_subject_key = $2 WHERE id = $1::uuid`, adm.ID, adm.OIDCSubjectKey); sErr != nil {
				_, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT ruru_set_oidc_sub`)
			}
			_, _ = tx.Exec(ctx, `RELEASE SAVEPOINT ruru_set_oidc_sub`)
		}
		for tid, r := range adm.TenantRoles {
			if tid == "" || !r.IsClientRole() {
				continue
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO admin_roles (admin_id, tenant_id, role)
				VALUES ($1::uuid, $2::uuid, $3)
				ON CONFLICT (admin_id, tenant_id) DO UPDATE SET role = EXCLUDED.role`,
				adm.ID, tid, string(r),
			); err != nil {
				return err
			}
		}
		for _, k := range adm.Passkeys {
			if _, err := tx.Exec(ctx, `
				INSERT INTO admin_mfa (admin_id, kind, credential_id, public_key, alg, created_at)
				VALUES ($1::uuid, 'webauthn', $2, $3, $4, $5)`,
				adm.ID, k.CredentialID, k.PublicKey, k.Alg, adm.CreatedAt,
			); err != nil {
				return err
			}
		}
		return nil
	})
}

// AddTenantRolesFromInviteAtomic consumes an unused unexpired invite and inserts
// ONLY the invited per-Client admin_roles rows (never altering other Clients'
// memberships or installation-wide admins.role except for MSP-scoped invites, ).
func (s *PgStore) AddTenantRolesFromInviteAtomic(ctx context.Context, tokenHash []byte, usedAt time.Time, adminID string, mspElevation Role, tenantRoles map[string]Role) (*Admin, error) {
	var out *Admin
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE admin_invites
			   SET used_at = $2
			 WHERE token_hash = $1 AND used_at IS NULL AND expires_at > $2`,
			tokenHash, usedAt,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalidInvite
		}
		if mspElevation == RoleMSPAdmin {
			upd, err := tx.Exec(ctx, `
				UPDATE admins
				   SET role = 'msp_admin', tenant_ids = ARRAY[]::text[], session_version = session_version + 1
				 WHERE id = $1::uuid AND disabled_at IS NULL`,
				adminID,
			)
			if err != nil {
				return err
			}
			if upd.RowsAffected() != 1 {
				return ErrInvalidInvite
			}
		} else {
			for tid, r := range tenantRoles {
				if tid == "" || !r.IsClientRole() {
					continue
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO admin_roles (admin_id, tenant_id, role)
					VALUES ($1::uuid, $2::uuid, $3)
					ON CONFLICT (admin_id, tenant_id) DO UPDATE SET role = EXCLUDED.role`,
					adminID, tid, string(r),
				); err != nil {
					return err
				}
			}
			upd, err := tx.Exec(ctx, `
				UPDATE admins
				   SET tenant_ids = COALESCE((SELECT array_agg(tenant_id::text ORDER BY tenant_id) FROM admin_roles WHERE admin_id = $1::uuid), ARRAY[]::text[]),
				       session_version = session_version + 1
				 WHERE id = $1::uuid AND disabled_at IS NULL`,
				adminID,
			)
			if err != nil {
				return err
			}
			if upd.RowsAffected() != 1 {
				return ErrInvalidInvite
			}
		}
		adm, err := loadAdminLocked(ctx, tx, selectAdminCols+` WHERE id = $1::uuid`, adminID)
		if err != nil {
			return err
		}
		out = adm
		return nil
	})
	return out, err
}

// CreateSession inserts a server-side session only if the admin is still active
// and still at expectedVersion.
func (s *PgStore) CreateSession(ctx context.Context, sess *Session, expectedVersion uint64) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var (
			disabledAt *time.Time
			ver        int64
		)
		err := tx.QueryRow(ctx, `SELECT disabled_at, session_version FROM admins WHERE id = $1::uuid`, sess.AdminID).Scan(&disabledAt, &ver)
		if err != nil || disabledAt != nil || ver < 1 || uint64(ver) != expectedVersion {
			return ErrInvalidCredentials
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO admin_sessions (id, token_hash, admin_id, session_version, csrf_secret, created_at, last_seen_at, expires_at, fresh_webauthn_at, source_ip, revoked, mfa_setup_only)
			VALUES ($1::uuid, $2, $3::uuid, $4, $5, $6, $7, $8, $9, $10, false, $11)`,
			sess.ID, sess.TokenHash, sess.AdminID, safeSessionVersionInt64(sess.SessionVersion),
			sess.CSRFSecret, sess.CreatedAt, sess.LastSeenAt, sess.ExpiresAt, sess.FreshWebAuthnAt, sess.SourceIP, sess.MFASetupOnly,
		)
		return err
	})
}

// GetSessionByTokenHash fetches a session by its SHA-256 cookie hash.
func (s *PgStore) GetSessionByTokenHash(ctx context.Context, tokenHash []byte) (*Session, error) {
	var out *Session
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		var (
			sess Session
			ver  int64
		)
		err := tx.QueryRow(ctx, `
		SELECT id::text, token_hash, admin_id::text, session_version, csrf_secret,
		       created_at, last_seen_at, expires_at, fresh_webauthn_at, source_ip, revoked, mfa_setup_only
		  FROM admin_sessions
		 WHERE token_hash = $1`, tokenHash).Scan(
			&sess.ID, &sess.TokenHash, &sess.AdminID, &ver, &sess.CSRFSecret,
			&sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt, &sess.FreshWebAuthnAt,
			&sess.SourceIP, &sess.Revoked, &sess.MFASetupOnly,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrSessionExpired
			}
			return err
		}
		if ver < 1 {
			ver = 1
		}
		sess.SessionVersion = uint64(ver)
		out = &sess
		return nil
	})
	return out, err
}

// TouchSession updates last_seen_at for idle-timeout enforcement.
func (s *PgStore) TouchSession(ctx context.Context, tokenHash []byte, lastSeen time.Time) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE admin_sessions SET last_seen_at = $2 WHERE token_hash = $1`, tokenHash, lastSeen)
		return err
	})
}

// RevokeSessionByTokenHash marks a session revoked.
func (s *PgStore) RevokeSessionByTokenHash(ctx context.Context, tokenHash []byte) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE admin_sessions SET revoked = true WHERE token_hash = $1`, tokenHash)
		return err
	})
}

// RevokeSessionByID revokes 1 session owned by adminID.
func (s *PgStore) RevokeSessionByID(ctx context.Context, adminID, sessionID string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE admin_sessions SET revoked = true
			 WHERE id = $1::uuid AND admin_id = $2::uuid`,
			sessionID, adminID,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrForbidden
		}
		return nil
	})
}

// DeleteSessionByTokenHash deletes a session row completely on elevation.
func (s *PgStore) DeleteSessionByTokenHash(ctx context.Context, tokenHash []byte) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM admin_sessions WHERE token_hash = $1`, tokenHash)
		return err
	})
}

// DeleteSessionByID deletes a session row completely on elevation.
func (s *PgStore) DeleteSessionByID(ctx context.Context, adminID, sessionID string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM admin_sessions WHERE id = $1::uuid AND admin_id = $2::uuid`, sessionID, adminID)
		return err
	})
}

// ListActiveSessions lists all live, non-revoked, non-idle sessions for adminID.
func (s *PgStore) ListActiveSessions(ctx context.Context, adminID string, sessionVersion uint64, now time.Time, maxIdle time.Duration) ([]*Session, error) {
	var out []*Session
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		idleCutoff := now.Add(-maxIdle)
		rows, err := tx.Query(ctx, `
			SELECT id::text, admin_id::text, session_version, csrf_secret,
			       created_at, last_seen_at, expires_at, fresh_webauthn_at, source_ip, revoked, mfa_setup_only
			  FROM admin_sessions
			 WHERE admin_id = $1::uuid
			   AND revoked = false
			   AND session_version = $2
			   AND expires_at > $3
			   AND last_seen_at >= $4
			 ORDER BY created_at DESC`,
			adminID, safeSessionVersionInt64(sessionVersion), now, idleCutoff,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				sess Session
				ver  int64
			)
			if err := rows.Scan(
				&sess.ID, &sess.AdminID, &ver, &sess.CSRFSecret,
				&sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt,
				&sess.FreshWebAuthnAt, &sess.SourceIP, &sess.Revoked, &sess.MFASetupOnly,
			); err != nil {
				return err
			}
			if ver < 1 {
				ver = 1
			}
			sess.SessionVersion = uint64(ver)
			out = append(out, &sess)
		}
		return rows.Err()
	})
	return out, err
}

func safeSessionVersionInt64(v uint64) int64 {
	if v < 1 {
		return 1
	}
	const maxSigned = uint64(1<<63 - 1)
	if v > maxSigned {
		return int64(maxSigned)
	}
	return int64(v) // #nosec G115 -- clamped to [1, math.MaxInt64] directly above.
}

// CreateHomeCustomerSession creates a new session for a Home customer.
func (s *PgStore) CreateHomeCustomerSession(ctx context.Context, sess *HomeCustomerSession) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO home_customer_sessions (id, tenant_id, token_hash, csrf_secret, created_at, last_seen_at, expires_at, fresh_webauthn_at, source_ip, revoked)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			sess.ID, sess.TenantID, sess.TokenHash, sess.CSRFSecret,
			sess.CreatedAt, sess.LastSeenAt, sess.ExpiresAt, sess.FreshWebAuthnAt,
			sess.SourceIP, sess.Revoked)
		return err
	})
}

// GetHomeCustomerSessionByTokenHash retrieves a session by its token hash.
func (s *PgStore) GetHomeCustomerSessionByTokenHash(ctx context.Context, tokenHash []byte) (*HomeCustomerSession, error) {
	var sess HomeCustomerSession
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var sourceIP netip.Addr
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, token_hash, csrf_secret, created_at, last_seen_at, expires_at, fresh_webauthn_at, source_ip, revoked
			FROM home_customer_sessions
			WHERE token_hash = $1`, tokenHash).Scan(
			&sess.ID, &sess.TenantID, &sess.TokenHash, &sess.CSRFSecret,
			&sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt, &sess.FreshWebAuthnAt,
			&sourceIP, &sess.Revoked)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		sess.SourceIP = sourceIP
		return nil
	})
	return &sess, err
}

// TouchHomeCustomerSession updates the last_seen_at timestamp for a session.
func (s *PgStore) TouchHomeCustomerSession(ctx context.Context, tokenHash []byte, now time.Time) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE home_customer_sessions
			SET last_seen_at = $1
			WHERE token_hash = $2`, now, tokenHash)
		return err
	})
}

// RevokeHomeCustomerSession revokes a session by token hash.
func (s *PgStore) RevokeHomeCustomerSession(ctx context.Context, tokenHash []byte) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE home_customer_sessions
			SET revoked = true
			WHERE token_hash = $1`, tokenHash)
		return err
	})
}

// RevokeAllHomeCustomerSessions revokes all sessions for a tenant.
func (s *PgStore) RevokeAllHomeCustomerSessions(ctx context.Context, tenantID string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE home_customer_sessions
			SET revoked = true
			WHERE tenant_id = $1`, tenantID)
		return err
	})
}

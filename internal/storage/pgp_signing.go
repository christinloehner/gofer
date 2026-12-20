package storage

import (
	"context"
	"database/sql"
)

const pgpSigningSchema = `
CREATE TABLE IF NOT EXISTS pgp_signing_settings (
    account_id TEXT PRIMARY KEY NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    mode TEXT NOT NULL CHECK (mode IN ('off', 'manual', 'always')),
    ai_signing INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pgp_draft_signing (
    message_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS pgp_signing_keys (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    public_key TEXT NOT NULL,
    encrypted_key BLOB NOT NULL,
    publish_status TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (account_id, address)
);`

func migrateV170ToV171(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_version").Scan(&version); err != nil || version >= 171 {
		return err
	}
	accounts, err := tableExistsTx(tx, "accounts")
	if err != nil {
		return err
	}
	if accounts {
		if _, err := tx.Exec(pgpSigningSchema); err != nil {
			return err
		}
	}
	if err := markSchemaVersion(tx, 171); err != nil {
		return err
	}
	return tx.Commit()
}

// PGPSigningKey describes the key assigned to a sender address.
type PGPSigningKey struct {
	Address, Fingerprint, Public, Status string
	Encrypted                            []byte
}

// PGPSigningMode returns off for an account without a saved preference.
func (db *DB) PGPSigningMode(ctx context.Context, account string) (string, error) {
	var mode string
	err := db.Read().QueryRowContext(ctx, `SELECT mode FROM pgp_signing_settings WHERE account_id=?`, account).Scan(&mode)
	if err == sql.ErrNoRows {
		return "off", nil
	}
	return mode, err
}

// SetPGPSigningMode saves the account's signing preference.
func (db *DB) SetPGPSigningMode(ctx context.Context, account, mode string) error {
	_, err := db.Write().ExecContext(ctx, `INSERT INTO pgp_signing_settings (account_id, mode) VALUES (?,?)
		ON CONFLICT(account_id) DO UPDATE SET mode=excluded.mode`, account, mode)
	return err
}

// PGPAISigning reports whether AI access may send mail signed by this account.
// An account without a saved choice does not allow it.
func (db *DB) PGPAISigning(ctx context.Context, account string) (bool, error) {
	var allowed bool
	err := db.Read().QueryRowContext(ctx, `SELECT ai_signing FROM pgp_signing_settings WHERE account_id=?`, account).Scan(&allowed)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return allowed, err
}

// SetPGPAISigning saves whether AI access may sign, keeping the signing mode.
func (db *DB) SetPGPAISigning(ctx context.Context, account string, allowed bool) error {
	_, err := db.Write().ExecContext(ctx, `INSERT INTO pgp_signing_settings (account_id, mode, ai_signing) VALUES (?,'off',?)
		ON CONFLICT(account_id) DO UPDATE SET ai_signing=excluded.ai_signing`, account, allowed)
	return err
}

// PGPSigningKeys lists public metadata for the account.
func (db *DB) PGPSigningKeys(ctx context.Context, account string) ([]PGPSigningKey, error) {
	rows, err := db.Read().QueryContext(ctx, `SELECT address, fingerprint, public_key, publish_status FROM pgp_signing_keys WHERE account_id=? ORDER BY address`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []PGPSigningKey
	for rows.Next() {
		var key PGPSigningKey
		if err := rows.Scan(&key.Address, &key.Fingerprint, &key.Public, &key.Status); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

// PGPSigningKeyFor loads only the key assigned to the exact sender.
func (db *DB) PGPSigningKeyFor(ctx context.Context, account, address string) (PGPSigningKey, error) {
	key := PGPSigningKey{Address: address}
	err := db.Read().QueryRowContext(ctx, `SELECT fingerprint, public_key, encrypted_key FROM pgp_signing_keys WHERE account_id=? AND address=?`, account, address).
		Scan(&key.Fingerprint, &key.Public, &key.Encrypted)
	return key, err
}

// AddPGPSigningKey refuses to replace an existing key for the address.
func (db *DB) AddPGPSigningKey(ctx context.Context, account string, key PGPSigningKey) error {
	_, err := db.Write().ExecContext(ctx, `INSERT INTO pgp_signing_keys(account_id,address,fingerprint,public_key,encrypted_key) VALUES (?,?,?,?,?)`, account, key.Address, key.Fingerprint, key.Public, key.Encrypted)
	return err
}

// RemovePGPSigningKey removes only the fingerprint confirmed by the user.
func (db *DB) RemovePGPSigningKey(ctx context.Context, account, address, fingerprint string) error {
	result, err := db.Write().ExecContext(ctx, `DELETE FROM pgp_signing_keys WHERE account_id=? AND address=? AND fingerprint=?`, account, address, fingerprint)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err == nil && rows == 0 {
		return sql.ErrNoRows
	}
	return err
}

// PGPSigningCertificate returns the current assignment without reading private material.
func (db *DB) PGPSigningCertificate(ctx context.Context, account, address string) (PGPSigningKey, error) {
	key := PGPSigningKey{Address: address}
	err := db.Read().QueryRowContext(ctx, `SELECT fingerprint, public_key, publish_status FROM pgp_signing_keys WHERE account_id=? AND address=?`, account, address).
		Scan(&key.Fingerprint, &key.Public, &key.Status)
	return key, err
}

// DraftPGPSign reports whether the author requested manual signing in this draft.
// An unknown draft returns false; a read failure is returned to the caller.
func (db *DB) DraftPGPSign(ctx context.Context, id string) (bool, error) {
	var requested bool
	err := db.Read().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pgp_draft_signing WHERE message_id=?)`, id).Scan(&requested)
	return requested, err
}

// SetPGPPublishStatus records the last result from the keyserver for this assignment.
func (db *DB) SetPGPPublishStatus(ctx context.Context, account string, key PGPSigningKey, status string) error {
	_, err := db.Write().ExecContext(ctx, `UPDATE pgp_signing_keys SET publish_status=? WHERE account_id=? AND address=? AND fingerprint=?`, status, account, key.Address, key.Fingerprint)
	return err
}

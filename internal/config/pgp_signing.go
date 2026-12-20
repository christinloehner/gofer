package config

import (
	"context"

	"github.com/cristianadrielbraun/gofer/internal/storage"
)

// AddPGPSigningKey seals a private key to its owner, mailbox, address and fingerprint.
func (s *AccountStore) AddPGPSigningKey(ctx context.Context, owner, account string, key storage.PGPSigningKey, private []byte) error {
	var err error
	key.Encrypted, err = s.encryptPassword(owner, account, "pgp-signing:"+key.Fingerprint+":"+key.Address, string(private))
	if err != nil {
		return err
	}
	return s.db.AddPGPSigningKey(ctx, account, key)
}

// PGPSigningMaterial opens the private key for the exact sender.
func (s *AccountStore) PGPSigningMaterial(ctx context.Context, owner, account, address string) (string, []byte, error) {
	key, err := s.db.PGPSigningKeyFor(ctx, account, address)
	if err != nil {
		return "", nil, err
	}
	private, err := s.decryptPassword(owner, account, "pgp-signing:"+key.Fingerprint+":"+key.Address, key.Encrypted)
	return key.Fingerprint, []byte(private), err
}

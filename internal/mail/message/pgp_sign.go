package message

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/gopenpgp/v3/crypto"
	gomessage "github.com/emersion/go-message"
	"github.com/emersion/go-message/textproto"
)

// PreparePGPSigningKey generates or imports one key and returns the material
// ready for storage. The caller must seal the private bytes before persisting.
func PreparePGPSigningKey(name, address, armored string, passphrase []byte) (fingerprint, public string, private []byte, err error) {
	var key *pgp.Key
	if armored == "" {
		key, err = pgp.PGP().KeyGeneration().AddUserId(name, address).New().GenerateKey()
		if err != nil {
			return "", "", nil, err
		}
	} else {
		key, err = pgp.NewPrivateKeyFromArmored(armored, passphrase)
		if err != nil {
			return "", "", nil, err
		}
	}
	defer key.ClearPrivateParams()
	if err := pgpKeyForSender(key, address, time.Now()); err != nil {
		return "", "", nil, err
	}
	public, err = key.GetArmoredPublicKey()
	if err != nil {
		return "", "", nil, err
	}
	private, err = key.Serialize()
	return strings.ToUpper(key.GetFingerprint()), public, private, err
}

func pgpKeyForSender(key *pgp.Key, sender string, now time.Time) error {
	entity := key.GetEntity()
	signing, ok := entity.SigningKey(now, nil)
	if !ok || signing.PrivateKey == nil || signing.PrivateKey.Encrypted || signing.PrivateKey.PrivateKey == nil {
		return errors.New("no usable private signing key")
	}
	return pgpValidSenderIdentity(key, sender, now)
}

// PGPSigningCertificateUsable checks if the stored public certificate still
// has a current signing key and self-certified identity for this address.
func PGPSigningCertificateUsable(armored, sender string) bool {
	key, err := pgp.NewKeyFromArmored(armored)
	if err != nil {
		return false
	}
	now := time.Now()
	_, usable := key.GetEntity().SigningKey(now, nil)
	return usable && pgpValidSenderIdentity(key, sender, now) == nil
}

func pgpValidSenderIdentity(key *pgp.Key, sender string, now time.Time) error {
	for _, identity := range key.GetEntity().Identities {
		if !strings.EqualFold(identity.UserId.Email, sender) {
			continue
		}
		if certification, err := identity.Verify(now, nil); err == nil && !identity.Revoked(certification, now, nil) {
			return nil
		}
	}
	return errors.New("key has no valid user ID for the sender")
}

// BuildPGPSignedMIME signs the serialized MIME entity and writes exactly those
// bytes into the outer multipart/signed. Envelope headers remain independent.
func BuildPGPSignedMIME(ctx context.Context, msg *OutgoingMessage, includeBcc bool, private []byte) ([]byte, error) {
	if msg == nil {
		return nil, errors.New("message is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key, err := pgp.NewKey(private)
	if err != nil {
		return nil, err
	}
	defer key.ClearPrivateParams()
	if err := pgpKeyForSender(key, msg.FromEmail, time.Now()); err != nil {
		return nil, err
	}
	if msg.MessageID == "" {
		msg.MessageID = NewMessageID()
	}
	if msg.Date.IsZero() {
		msg.Date = time.Now().UTC()
	}

	var entity bytes.Buffer
	root := outgoingMIMEBody(msg)
	var inner gomessage.Header
	if err := applyMIMEEntityHeaders(&inner, root); err != nil {
		return nil, err
	}
	writer, err := gomessage.CreateWriter(&entity, inner)
	if err != nil {
		return nil, err
	}
	if err := writeMIMEEntity(writer, root); err != nil {
		return nil, err
	}
	signer, err := pgp.PGP().Sign().SigningKey(key).Detached().New()
	if err != nil {
		return nil, err
	}
	// Mail stored in an mbox gets ">" before a line starting "From ", which
	// would break the signature (RFC 3156, section 3). Only quoted-printable
	// text has such lines here, and there "=46" is the same "F".
	signed := bytes.ReplaceAll(entity.Bytes(), []byte("\r\nFrom "), []byte("\r\n=46rom "))
	signature, err := signer.Sign(signed, pgp.Armor)
	if err != nil {
		return nil, err
	}
	hash, err := pgpSignatureHash(signature)
	if err != nil {
		return nil, err
	}
	header, err := outgoingMIMEHeader(msg, includeBcc, nil)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	boundary := multipart.NewWriter(&out).Boundary()
	header.Set("MIME-Version", "1.0")
	header.Set("Content-Type", mime.FormatMediaType("multipart/signed", map[string]string{
		"boundary": boundary, "protocol": "application/pgp-signature", "micalg": hash,
	}))
	if err := textproto.WriteHeader(&out, header.Header.Header); err != nil {
		return nil, err
	}
	fmt.Fprintf(&out, "--%s\r\n", boundary)
	out.Write(signed)
	fmt.Fprintf(&out, "\r\n--%s\r\nContent-Type: application/pgp-signature\r\nContent-Description: OpenPGP digital signature\r\n\r\n", boundary)
	out.WriteString(normalizeMIMEText(string(signature)))
	fmt.Fprintf(&out, "\r\n--%s--\r\n", boundary)
	return out.Bytes(), nil
}

func pgpSignatureHash(signature []byte) (string, error) {
	block, err := armor.Decode(bytes.NewReader(signature))
	if err != nil {
		return "", err
	}
	value, err := packet.Read(block.Body)
	if err != nil {
		return "", err
	}
	sig, ok := value.(*packet.Signature)
	if !ok {
		return "", errors.New("expected an OpenPGP signature packet")
	}
	switch sig.Hash {
	case crypto.SHA256:
		return "pgp-sha256", nil
	case crypto.SHA384:
		return "pgp-sha384", nil
	case crypto.SHA512:
		return "pgp-sha512", nil
	default:
		return "", errors.New("unsupported OpenPGP MIME signature hash")
	}
}

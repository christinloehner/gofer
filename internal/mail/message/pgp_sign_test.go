package message

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	pgp "github.com/ProtonMail/gopenpgp/v3/crypto"
)

func TestPGPSignedMIME(t *testing.T) {
	const address = "alex@example.test"
	_, public, private, err := PreparePGPSigningKey("Alex", address, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	publicKey, err := pgp.NewKeyFromArmored(public)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := pgp.PGP().Verify().VerificationKey(publicKey).New()
	if err != nil {
		t.Fatal(err)
	}
	attachment := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(attachment, []byte("Test attachment\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"Grüße\nZweite Zeile", "Grüße\nZweite Zeile\n"} {
		for _, includeBcc := range []bool{false, true} {
			msg := &OutgoingMessage{
				FromEmail: address, To: []*mail.Address{{Address: "robin@example.test"}},
				Bcc:     []*mail.Address{{Address: "sam@example.test"}},
				Subject: "Grüße", TextBody: body, HTMLBody: "<p>Grüße</p>",
				Attachments: []OutgoingAttachment{{Filename: "notes.txt", ContentType: "text/plain", Path: attachment}},
			}
			raw, err := BuildPGPSignedMIME(context.Background(), msg, includeBcc, private)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := mail.ReadMessage(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if got := parsed.Header.Get("Bcc") != ""; got != includeBcc {
				t.Fatalf("Bcc header present = %t, want %t", got, includeBcc)
			}
			media, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
			if err != nil || media != "multipart/signed" || params["protocol"] != "application/pgp-signature" || !strings.HasPrefix(params["micalg"], "pgp-sha") {
				t.Fatalf("signed MIME header: %s %v (%v)", media, params, err)
			}
			fullBody, err := io.ReadAll(parsed.Body)
			if err != nil {
				t.Fatal(err)
			}
			opening := []byte("--" + params["boundary"] + "\r\n")
			closing := []byte("\r\n--" + params["boundary"])
			entity, _, ok := bytes.Cut(bytes.TrimPrefix(fullBody, opening), closing)
			if !ok || !bytes.Contains(entity, []byte("notes.txt")) {
				t.Fatal("signed entity does not contain its attachment")
			}
			reader := multipart.NewReader(bytes.NewReader(fullBody), params["boundary"])
			if _, err := reader.NextRawPart(); err != nil {
				t.Fatal(err)
			}
			part, err := reader.NextRawPart()
			if err != nil || part.Header.Get("Content-Type") != "application/pgp-signature" {
				t.Fatalf("signature MIME part: %v", err)
			}
			signature, err := io.ReadAll(part)
			if err != nil {
				t.Fatal(err)
			}
			result, err := verifier.VerifyDetached(entity, signature, pgp.Armor)
			if err != nil {
				t.Fatal(err)
			}
			if err := result.SignatureError(); err != nil {
				t.Fatal(err)
			}
			msg.FromEmail = "other@example.test"
			if _, err := BuildPGPSignedMIME(context.Background(), msg, includeBcc, private); err == nil {
				t.Fatal("signing with an unmatched From was accepted")
			}
			if body == "Grüße\nZweite Zeile" && !includeBcc {
				verifyPGPWithGnuPG(t, public, entity, signature)
			}
		}
	}
}

func verifyPGPWithGnuPG(t *testing.T, public string, entity, signature []byte) {
	t.Helper()
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Log("GnuPG unavailable; skipped independent verification")
		return
	}
	home := t.TempDir()
	for name, contents := range map[string][]byte{"public.asc": []byte(public), "signed.mime": entity, "signature.asc": signature} {
		if err := os.WriteFile(filepath.Join(home, name), contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"--import", "public.asc"}, {"--verify", "signature.asc", "signed.mime"}} {
		cmd := exec.CommandContext(t.Context(), gpg, append([]string{"--homedir", home, "--no-options", "--batch", "--no-tty", "--auto-key-locate", "local"}, args...)...)
		cmd.Dir = home
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatal(fmt.Errorf("GnuPG %v: %w\n%s", args, err, output))
		}
	}
}

func TestPGPImportLockedKey(t *testing.T) {
	const address = "alex@example.test"
	passphrase := []byte("test passphrase")
	key, err := pgp.PGP().KeyGeneration().AddUserId("Alex", address).New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	locked, err := pgp.PGP().LockKey(key, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	armored, err := locked.Armor()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := PreparePGPSigningKey("Alex", address, armored, []byte("wrong")); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	fingerprint, _, private, err := PreparePGPSigningKey("Alex", address, armored, passphrase)
	defer clear(private)
	if err != nil || !strings.EqualFold(fingerprint, key.GetFingerprint()) {
		t.Fatalf("imported fingerprint = %q, err = %v", fingerprint, err)
	}
}

func TestPGPSignedMIMERequiresAMessage(t *testing.T) {
	_, _, private, err := PreparePGPSigningKey("Alex", "alex@example.test", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	if _, err := BuildPGPSignedMIME(t.Context(), nil, false, private); err == nil {
		t.Fatal("a missing message was accepted")
	}
}

// Delivery to an mbox puts ">" before a line starting "From ", which would
// break the signature, so such lines are encoded before signing (RFC 3156).
func TestPGPSignedMIMEHasNoFromLines(t *testing.T) {
	const address = "alex@example.test"
	_, _, private, err := PreparePGPSigningKey("Alex", address, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	raw, err := BuildPGPSignedMIME(t.Context(), &OutgoingMessage{FromEmail: address, TextBody: "From Monday on\nFrom Friday on"}, false, private)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("\r\nFrom ")) {
		t.Fatal("the signed message has a line starting \"From \"")
	}
	if !bytes.Contains(raw, []byte("\r\n=46rom Monday on\r\n=46rom Friday on")) {
		t.Fatal("the lines are not encoded as quoted-printable")
	}
}

package handler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/cristianadrielbraun/gofer/internal/i18n"
	"github.com/cristianadrielbraun/gofer/internal/mail"
	"github.com/cristianadrielbraun/gofer/internal/mail/message"
	"github.com/cristianadrielbraun/gofer/internal/storage"
)

var errPGPSigning = errors.New("OpenPGP signing failed for the sender address")

// errPGPAISigning is the refusal of a mailbox that doesn't let AI access sign.
var errPGPAISigning = fmt.Errorf("%w: AI access may not sign", errPGPSigning)

// errPGPQueuedUnsigned stops a message that was queued unsigned in a mailbox
// that has since been set to always sign.
var errPGPQueuedUnsigned = fmt.Errorf("%w: queued unsigned", errPGPSigning)

// pgpFailureKey names the text that explains a signing failure.
func pgpFailureKey(err error) string {
	if errors.Is(err, errPGPAISigning) {
		return "pgp.ai_sign_refused"
	}
	if errors.Is(err, errPGPQueuedUnsigned) {
		return "pgp.queued_unsigned"
	}
	return "pgp.sign_failed"
}

// signedWith records the key that signed the waiting message and whether AI
// access asked for it, which delivery checks again.
func (s *outgoingMessageSnapshot) signedWith(ctx context.Context, fingerprint string) {
	s.PGPFingerprint = fingerprint
	s.PGPByAI = fingerprint != "" && mcpInvocation(ctx)
}

// buildComposeDelivery writes the MIME to deliver and returns the fingerprint
// of the key that signed it, or "" for an unsigned message. It signs when the
// mailbox always signs or the author ticked the box, so a waiting message that
// is saved again follows the box and the sender's key as they are now. AI
// access signs only for a mailbox that allows it; otherwise it is refused
// with errPGPAISigning rather than sent unsigned.
func (h *Handler) buildComposeDelivery(ctx context.Context, account, transport string, msg *message.OutgoingMessage) ([]byte, string, error) {
	mode, err := h.db.PGPSigningMode(ctx, account)
	if err != nil {
		return nil, "", fmt.Errorf("load mailbox signing mode: %w", err)
	}
	if mode != "always" && !msg.PGPSign {
		raw, err := buildOutgoingMIME(transport, msg)
		return raw, "", err
	}
	if h.auth == nil || !h.auth.IsEnabled() || mode == "off" {
		return nil, "", errPGPSigning
	}
	if mcpInvocation(ctx) {
		allowed, err := h.db.PGPAISigning(ctx, account)
		if err != nil {
			return nil, "", fmt.Errorf("load mailbox AI signing choice: %w", err)
		}
		if !allowed {
			return nil, "", errPGPAISigning
		}
	}
	fingerprint, private, err := h.accountStore.PGPSigningMaterial(ctx, h.userID(ctx), account, strings.ToLower(msg.FromEmail))
	defer clear(private)
	if err != nil {
		return nil, "", fmt.Errorf("%w: load signing material: %w", errPGPSigning, err)
	}
	raw, err := message.BuildPGPSignedMIME(ctx, msg, transport != storage.OutgoingTransportSMTP, private)
	if err != nil {
		return nil, "", fmt.Errorf("%w: prepare signed MIME: %w", errPGPSigning, err)
	}
	return raw, fingerprint, nil
}

func checkQueuedPGP(ctx context.Context, db *storage.DB, send storage.OutgoingSend, snapshot outgoingMessageSnapshot) error {
	// Calendar mail is never signed.
	if snapshot.CalendarReply != "" || snapshot.CalendarNotification != nil || snapshot.CalendarForward != "" {
		return nil
	}
	mode, err := db.PGPSigningMode(ctx, send.AccountID)
	if err != nil {
		return fmt.Errorf("read signing mode before delivery: %w", err)
	}
	if snapshot.PGPFingerprint == "" {
		if mode == "always" {
			return errPGPQueuedUnsigned
		}
		return nil
	}
	if mode == "off" {
		return errPGPSigning
	}
	if snapshot.PGPByAI {
		allowed, err := db.PGPAISigning(ctx, send.AccountID)
		if err != nil {
			return fmt.Errorf("read AI signing choice before delivery: %w", err)
		}
		if !allowed {
			return errPGPAISigning
		}
	}
	key, err := db.PGPSigningCertificate(ctx, send.AccountID, strings.ToLower(send.EnvelopeFrom))
	if errors.Is(err, sql.ErrNoRows) {
		return errPGPSigning
	}
	if err != nil {
		return fmt.Errorf("read signing certificate before delivery: %w", err)
	}
	if key.Fingerprint != snapshot.PGPFingerprint || !message.PGPSigningCertificateUsable(key.Public, key.Address) {
		return errPGPSigning
	}
	return nil
}

// failWaitingUnsignable stops the send waiting for a draft whose new version
// couldn't be signed, so the earlier, unsigned one isn't sent in its place.
// With a database per user the whole save is refused instead, and a refusal
// of AI access leaves alone what the user queued.
func (h *Handler) failWaitingUnsignable(ctx context.Context, saved composeDraftSaveResult, failure error) {
	if h.userMutationState != nil || mcpInvocation(ctx) || !errors.Is(failure, errPGPSigning) {
		return
	}
	waiting, err := h.db.OutgoingSendForMessageInternal(ctx, saved.MessageID)
	if err == nil && waiting != nil && waiting.Status == storage.OutgoingSendPending {
		if err = h.db.MarkPendingOutgoingSendFailed(ctx, waiting.ID, i18n.T(ctx, pgpFailureKey(failure))); err == nil {
			h.publishMutation(saved.AccountID, "scheduled")
		}
	}
	if err != nil {
		log.Printf("outgoing-send: stop unsigned message of account %s: %v", saved.AccountID, err)
	}
}

// finishPGPCheck stops a send before a provider sees it. Storage failures can
// retry; a missing or unusable key requires the account owner's attention.
func (s *userMailDeliveryScope) finishPGPCheck(ctx context.Context, send storage.OutgoingSend, failure error) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	text := pgpQueueErrorText(ctx, s.owner, failure)
	event := mail.Event{Type: mail.EventSendResult, UserID: s.owner, AccountID: s.id, Status: storage.OutgoingSendFailed, Error: text, Payload: map[string]any{"send_id": send.ID}}
	err := s.call(ctx, func(db *storage.DB) error {
		if !errors.Is(failure, errPGPSigning) && send.AttemptCount < outgoingSendMaxAttempts {
			delay := outgoingSendRetryDelayWithJitter(send.AttemptCount, s.runner.h.outgoingRandomValue())
			next := time.Now().Add(delay)
			event.Status = "retrying"
			event.Payload["attempt"] = send.AttemptCount
			event.Payload["next_attempt_at"] = next.Format(time.RFC3339)
			event.Payload["retry_in_seconds"] = retryInSeconds(delay)
			return db.FinishOutgoingSendWithRetry(ctx, send.ID, text, next)
		}
		return db.FinishOutgoingSendWithError(ctx, send.ID, storage.OutgoingSendFailed, text)
	})
	if err != nil {
		return false, errors.Join(failure, err)
	}
	s.runner.h.userIMAP.Events().Publish(event)
	return true, failure
}

func pgpQueueErrorText(ctx context.Context, owner string, failure error) string {
	ctx = i18n.ForUser(ctx, owner)
	if errors.Is(failure, errPGPSigning) {
		return i18n.T(ctx, pgpFailureKey(failure))
	}
	return i18n.T(ctx, "server.error.mailbox_unavailable")
}

package handler

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	stdmail "net/mail"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cristianadrielbraun/gofer/internal/auth"
	"github.com/cristianadrielbraun/gofer/internal/config"
	"github.com/cristianadrielbraun/gofer/internal/mail"
	"github.com/cristianadrielbraun/gofer/internal/mail/message"
	"github.com/cristianadrielbraun/gofer/internal/models"
	"github.com/cristianadrielbraun/gofer/internal/storage"
	"github.com/cristianadrielbraun/gofer/internal/store"
)

func TestPGPManagedDraftEditFollowsSigningChoice(t *testing.T) {
	f := newUserContactPushFixture(t, "carddav", http.NotFoundHandler())
	ctx := auth.ContextWithUser(t.Context(), &auth.User{ID: "alice"})
	account := f.accounts["alice"]
	manager := auth.NewManager(&auth.Config{Enabled: true, Mode: auth.ModeManaged}, f.system)
	if err := f.h.userAccounts.WithUser(ctx, "alice", func(local *config.AccountStore, db *storage.DB) error {
		h := &Handler{db: db, accountStore: local, auth: manager, blobStore: store.NewBlobStore(t.TempDir()), syncer: mail.NewSyncOrchestrator(db, nil, nil, nil)}
		if err := db.UpsertFolders(ctx, []storage.UpsertFolderInput{{ID: "drafts", AccountID: account.ID, RemoteID: "drafts", Name: "Drafts", Role: "drafts", Selectable: true}}); err != nil {
			return err
		}
		if err := db.SetPGPSigningMode(ctx, account.ID, "manual"); err != nil {
			return err
		}
		fingerprint, public, private, err := message.PreparePGPSigningKey("Alice", account.Email, "", nil)
		if err != nil {
			return err
		}
		defer clear(private)
		key := storage.PGPSigningKey{Address: account.Email, Fingerprint: fingerprint, Public: public}
		if err := local.AddPGPSigningKey(ctx, "alice", account.ID, key, private); err != nil {
			return err
		}
		form := url.Values{
			"account_id": {account.ID}, "draft_id": {"<pgp-draft@example.test>"},
			"to": {"robin@example.test"}, "subject": {"Scheduled test"}, "body": {"Original body"},
			"pgp_sign": {"1"},
		}
		save := func() composeDraftSaveResult {
			t.Helper()
			r := httptest.NewRequest(http.MethodPost, "/compose/draft", strings.NewReader(form.Encode())).WithContext(ctx)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			saved, failure := h.saveUserComposeDraft(ctx, r)
			if failure != nil {
				t.Fatalf("save draft: %+v", failure)
			}
			return saved
		}
		saved := save()
		if !saved.PGPSign {
			t.Fatal("manual signing was not included in draft save")
		}
		outgoing, err := h.outgoingMessageFromDraft(ctx, saved.MessageID)
		if err != nil {
			return err
		}
		outgoing.PGPSign = saved.PGPSign
		send, err := h.queueOutgoingMessage(ctx, account.ID, saved.MessageID, saved.DraftID, outgoing, time.Now().Add(time.Hour), true)
		if err != nil {
			return err
		}

		// An edit decides again from the box and the key the sender has now.
		edit := func(body, signer string) {
			t.Helper()
			form.Set("body", body)
			save()
			edited, err := db.GetOutgoingSend(ctx, send.ID)
			if err != nil {
				t.Fatal(err)
			}
			var snapshot outgoingMessageSnapshot
			if err := json.Unmarshal(edited.MessageJSON, &snapshot); err != nil {
				t.Fatal(err)
			}
			signed := strings.Contains(string(edited.MIMEData), "multipart/signed")
			if snapshot.PGPFingerprint != signer || signed != (signer != "") || !strings.Contains(string(edited.MIMEData), body) {
				t.Fatalf("%s: signed = %t with %q, want key %q", body, signed, snapshot.PGPFingerprint, signer)
			}
			if err := checkQueuedPGP(ctx, db, edited, snapshot); err != nil {
				t.Fatalf("%s: delivery check: %v", body, err)
			}
		}
		edit("Edited body", fingerprint)

		form.Del("pgp_sign")
		edit("Box cleared", "")

		form.Set("pgp_sign", "1")
		edit("Box ticked again", fingerprint)

		if err := db.RemovePGPSigningKey(ctx, account.ID, account.Email, fingerprint); err != nil {
			return err
		}
		replacement, public, newPrivate, err := message.PreparePGPSigningKey("Alice", account.Email, "", nil)
		if err != nil {
			return err
		}
		defer clear(newPrivate)
		key = storage.PGPSigningKey{Address: account.Email, Fingerprint: replacement, Public: public}
		if err := local.AddPGPSigningKey(ctx, "alice", account.ID, key, newPrivate); err != nil {
			return err
		}
		edit("Signed with the new key", replacement)

		if err := db.SetPGPSigningMode(ctx, account.ID, "off"); err != nil {
			return err
		}
		form.Del("pgp_sign")
		edit("Signing turned off", "")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	err := f.h.userAccounts.WithAccountForUser(context.Background(), "bob", account.ID, func(*config.AccountStore, *storage.DB) error {
		t.Error("foreign owner reached the mailbox key store")
		return nil
	})
	if !errors.Is(err, storage.ErrAccountRoute) {
		t.Fatalf("foreign mailbox error = %v", err)
	}
}

func installPGPDeliveryTestKey(ctx context.Context, accounts *config.AccountStore, db *storage.DB, owner, id, address string) error {
	fingerprint, public, private, err := message.PreparePGPSigningKey("Test signer", address, "", nil)
	defer clear(private)
	if err != nil {
		return err
	}
	key := storage.PGPSigningKey{Address: address, Fingerprint: fingerprint, Public: public}
	if err := accounts.AddPGPSigningKey(ctx, owner, id, key, private); err != nil {
		return err
	}
	return db.SetPGPSigningMode(ctx, id, "always")
}

func TestPGPGmailDeliveryAndIdentitySMTPPreserveSignedMIME(t *testing.T) {
	h, db, gmail := newGmailOutgoingTestHandler(t, "user@example.com")
	h.auth = auth.NewManager(&auth.Config{Enabled: true, Mode: auth.ModePersonal}, db)
	ctx := auth.ContextWithUser(t.Context(), &auth.User{ID: "default"})
	smtp := newRecordingSMTPServer(t)
	identity := ownSMTPIdentity(t, h, "default", "acc", smtp)
	for _, address := range []string{"user@example.com", identity.Email} {
		if err := installPGPDeliveryTestKey(ctx, h.accountStore, db, "default", "acc", address); err != nil {
			t.Fatal(err)
		}
	}
	for _, transport := range []string{storage.OutgoingTransportGmail, storage.OutgoingTransportSMTP} {
		t.Run(transport, func(t *testing.T) {
			msg := &message.OutgoingMessage{
				FromEmail: "user@example.com", Subject: "Test mail", TextBody: "Synthetic body",
				To: []*stdmail.Address{{Address: "robin@example.test"}}, Bcc: []*stdmail.Address{{Address: "sam@example.test"}},
			}
			if transport == storage.OutgoingTransportSMTP {
				identityComposeSender(identity).apply(msg)
			}
			send, err := h.queueOutgoingMessage(ctx, "acc", 0, "", msg, time.Now().Add(-time.Minute), false)
			if err != nil {
				t.Fatal(err)
			}
			queued, err := db.GetOutgoingSend(ctx, send.ID)
			if err != nil {
				t.Fatal(err)
			}
			h.runDueOutgoingSends(ctx)
			saved, err := db.GetOutgoingSend(ctx, send.ID)
			if err != nil || saved.Status != storage.OutgoingSendSent {
				t.Fatalf("delivery = %s (%v): %s", saved.Status, err, saved.LastError)
			}
			var received string
			if transport == storage.OutgoingTransportGmail {
				received = string(gmail.delivered)
			} else {
				messages := smtp.messages()
				if len(messages) != 1 || len(messages[0].to) != 2 {
					t.Fatalf("SMTP saw %d messages or did not receive both envelope recipients", len(messages))
				}
				// DotReader normalizes line endings after reversing SMTP dot-stuffing.
				received = strings.ReplaceAll(messages[0].data, "\n", "\r\n")
			}
			if received != string(queued.MIMEData) {
				t.Fatal("transport changed the signed MIME bytes")
			}
			parsed, err := stdmail.ReadMessage(strings.NewReader(received))
			if err != nil {
				t.Fatal(err)
			}
			kind, _, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
			if err != nil || kind != "multipart/signed" || (parsed.Header.Get("Bcc") != "") != (transport != storage.OutgoingTransportSMTP) {
				t.Fatalf("unexpected MIME or Bcc header: %v", err)
			}
		})
	}
}

func TestPGPOutlookGraphPreservesSignedMIME(t *testing.T) {
	f := newOutlookSMTPFixture(t, "", func() (models.SendResult, bool, error) {
		t.Error("Outlook used SMTP without a grant")
		return models.SendFailed, false, nil
	})
	f.h.auth = auth.NewManager(&auth.Config{Enabled: true, Mode: auth.ModePersonal}, f.db)
	ctx := auth.ContextWithUser(t.Context(), &auth.User{ID: "default"})
	const address = "alex@example.com"
	if err := installPGPDeliveryTestKey(ctx, f.h.accountStore, f.db, "default", "acc", address); err != nil {
		t.Fatal(err)
	}
	msg := &message.OutgoingMessage{
		FromEmail: address, To: []*stdmail.Address{{Address: "robin@example.test"}},
		Bcc: []*stdmail.Address{{Address: "sam@example.test"}}, TextBody: "Synthetic body",
	}
	send, err := f.h.queueOutgoingMessage(ctx, "acc", 0, "", msg, time.Now().Add(-time.Minute), false)
	if err != nil {
		t.Fatal(err)
	}
	queued, err := f.db.GetOutgoingSend(ctx, send.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.h.runDueOutgoingSends(ctx)
	got, err := f.db.GetOutgoingSend(ctx, send.ID)
	if err != nil || got.Status != storage.OutgoingSendSent || f.graphSends != 1 {
		t.Fatalf("delivery = %s (%v); Graph requests = %d", got.Status, err, f.graphSends)
	}
	if string(f.graphMIME) != string(queued.MIMEData) {
		t.Fatal("Graph did not receive the exact signed MIME bytes")
	}
	parsed, err := stdmail.ReadMessage(strings.NewReader(string(f.graphMIME)))
	if err != nil {
		t.Fatal(err)
	}
	kind, _, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/signed" || parsed.Header.Get("Bcc") == "" {
		t.Fatalf("unexpected MIME or Bcc header: %v", err)
	}
}

// pgpSharedDraft runs a test on a handler that saves drafts and queues mail in
// one database, with a Drafts folder and a signing key for the mailbox.
func pgpSharedDraft(t *testing.T, run func(ctx context.Context, h *Handler, db *storage.DB, form url.Values)) {
	t.Helper()
	f := newUserContactPushFixture(t, "carddav", http.NotFoundHandler())
	ctx := auth.ContextWithUser(t.Context(), &auth.User{ID: "alice"})
	account := f.accounts["alice"]
	manager := auth.NewManager(&auth.Config{Enabled: true, Mode: auth.ModeManaged}, f.system)
	if err := f.h.userAccounts.WithUser(ctx, "alice", func(local *config.AccountStore, db *storage.DB) error {
		h := &Handler{db: db, accountStore: local, auth: manager, blobStore: store.NewBlobStore(t.TempDir()), syncer: mail.NewSyncOrchestrator(db, nil, nil, nil)}
		if err := db.UpsertFolders(ctx, []storage.UpsertFolderInput{{ID: "drafts", AccountID: account.ID, RemoteID: "drafts", Name: "Drafts", Role: "drafts", Selectable: true}}); err != nil {
			return err
		}
		if err := installPGPDeliveryTestKey(ctx, local, db, "alice", account.ID, account.Email); err != nil {
			return err
		}
		if err := db.SetPGPSigningMode(ctx, account.ID, "manual"); err != nil {
			return err
		}
		run(ctx, h, db, url.Values{
			"account_id": {account.ID}, "draft_id": {"<pgp-shared@example.test>"},
			"to": {"robin@example.test"}, "subject": {"Lunch on Friday?"}, "body": {"At noon"},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// pgpScheduleDraft saves the form as a draft and schedules it, as signed as
// its signing box says.
func pgpScheduleDraft(t *testing.T, ctx context.Context, h *Handler, form url.Values) storage.OutgoingSend {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/compose/draft", strings.NewReader(form.Encode())).WithContext(ctx)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	saved, failure := h.saveComposeDraftFromForm(ctx, r)
	if failure != nil {
		t.Fatalf("save draft: %+v", failure)
	}
	msg, err := h.outgoingMessageFromDraft(ctx, saved.MessageID)
	if err != nil {
		t.Fatal(err)
	}
	msg.PGPSign = saved.PGPSign
	send, err := h.queueOutgoingMessage(ctx, saved.AccountID, saved.MessageID, saved.DraftID, msg, time.Now().Add(time.Hour), true)
	if err != nil {
		t.Fatal(err)
	}
	return send
}

// A sent draft is removed only while it still matches what was sent.
func TestPGPSignedDraftStillMatchesWhatWasSent(t *testing.T) {
	pgpSharedDraft(t, func(ctx context.Context, h *Handler, db *storage.DB, form url.Values) {
		form.Set("pgp_sign", "1")
		send := pgpScheduleDraft(t, ctx, h, form)
		if !strings.Contains(string(send.MIMEData), "multipart/signed") {
			t.Fatal("the message was not signed")
		}
		if !h.deliveredSnapshotMatchesDraft(ctx, send) {
			t.Fatal("the signed draft would be kept after sending, ready to be sent again")
		}
	})
}

func TestPGPEditThatCannotSignStopsTheWaitingMessage(t *testing.T) {
	for _, route := range []string{"/compose/draft", "/compose/schedule"} {
		t.Run(route, func(t *testing.T) {
			pgpSharedDraft(t, func(ctx context.Context, h *Handler, db *storage.DB, form url.Values) {
				send := pgpScheduleDraft(t, ctx, h, form)
				keys, err := db.PGPSigningKeys(ctx, send.AccountID)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.RemovePGPSigningKey(ctx, send.AccountID, keys[0].Address, keys[0].Fingerprint); err != nil {
					t.Fatal(err)
				}
				form.Set("pgp_sign", "1")
				form.Set("schedule_at", time.Now().Add(2*time.Hour).UTC().Truncate(5*time.Minute).Format(time.RFC3339))
				r := httptest.NewRequest(http.MethodPost, route, strings.NewReader(form.Encode())).WithContext(ctx)
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				w := httptest.NewRecorder()
				if route == "/compose/draft" {
					h.handleComposeDraft(w, r)
				} else {
					h.handleComposeSchedule(w, r)
				}
				if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "could not sign") {
					t.Fatalf("answer = %d %s", w.Code, w.Body)
				}
				waiting, err := db.GetOutgoingSend(ctx, send.ID)
				if err != nil || waiting.Status != storage.OutgoingSendFailed || waiting.LastError == "" {
					t.Fatalf("the unsigned message is still waiting: %q %q %v", waiting.Status, waiting.LastError, err)
				}
			})
		})
	}
}

func TestPGPAlwaysSignStopsMessagesQueuedUnsigned(t *testing.T) {
	pgpSharedDraft(t, func(ctx context.Context, h *Handler, db *storage.DB, form url.Values) {
		send := pgpScheduleDraft(t, ctx, h, form)
		var snapshot outgoingMessageSnapshot
		if err := json.Unmarshal(send.MessageJSON, &snapshot); err != nil {
			t.Fatal(err)
		}
		if err := checkQueuedPGP(ctx, db, send, snapshot); err != nil {
			t.Fatalf("manual mode: %v", err)
		}
		if err := db.SetPGPSigningMode(ctx, send.AccountID, "always"); err != nil {
			t.Fatal(err)
		}
		err := checkQueuedPGP(ctx, db, send, snapshot)
		if !errors.Is(err, errPGPSigning) || pgpFailureKey(err) != "pgp.queued_unsigned" {
			t.Fatalf("an unsigned message would be sent from a mailbox that always signs: %v", err)
		}
		// Calendar mail is never signed.
		snapshot.CalendarReply = "BEGIN:VCALENDAR"
		if err := checkQueuedPGP(ctx, db, send, snapshot); err != nil {
			t.Fatalf("calendar reply: %v", err)
		}
	})
}

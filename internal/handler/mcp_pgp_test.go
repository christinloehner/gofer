package handler

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/cristianadrielbraun/gofer/internal/config"
	"github.com/cristianadrielbraun/gofer/internal/mail/message"
	"github.com/cristianadrielbraun/gofer/internal/storage"
)

// A signature speaks for the owner, so an AI client signs only for a mailbox
// that allows it, and a refused message is not sent unsigned instead.
func TestManagedMCPSignsOnlyWithTheMailboxsLeave(t *testing.T) {
	f := newManagedMCPFixture(t)
	alex := f.session(t, managedMCPAlex)
	mailbox := f.seedMailbox(t, managedMCPAlex, "alex", "me@example.org")
	if err := f.accounts.WithUser(t.Context(), managedMCPAlex, func(local *config.AccountStore, db *storage.DB) error {
		fingerprint, public, private, err := message.PreparePGPSigningKey("Alex", "me@example.org", "", nil)
		if err != nil {
			return err
		}
		defer clear(private)
		key := storage.PGPSigningKey{Address: "me@example.org", Fingerprint: fingerprint, Public: public}
		if err := local.AddPGPSigningKey(t.Context(), managedMCPAlex, mailbox.accountID, key, private); err != nil {
			return err
		}
		return db.SetPGPSigningMode(t.Context(), mailbox.accountID, "always")
	}); err != nil {
		t.Fatal(err)
	}
	send := func(extra map[string]any) (mcpSendOut, string, bool) {
		t.Helper()
		args := map[string]any{"account_id": mailbox.accountID, "to": []string{"robin@example.org"}, "subject": "Lunch on Friday?", "body": "See you."}
		for name, value := range extra {
			args[name] = value
		}
		out, result := mcpCall[mcpSendOut](t, alex, "send_message", args)
		return out, mcpResultText(result), result.IsError
	}
	set := func(mode string, allowed bool) {
		t.Helper()
		f.inStore(t, managedMCPAlex, func(db *storage.DB) error {
			if err := db.SetPGPSigningMode(t.Context(), mailbox.accountID, mode); err != nil {
				return err
			}
			return db.SetPGPAISigning(t.Context(), mailbox.accountID, allowed)
		})
	}
	waiting := func(id string) (storage.OutgoingSend, outgoingMessageSnapshot, error) {
		t.Helper()
		var send storage.OutgoingSend
		var snapshot outgoingMessageSnapshot
		var check error
		f.inStore(t, managedMCPAlex, func(db *storage.DB) error {
			var err error
			if send, err = db.GetOutgoingSend(t.Context(), id); err != nil {
				return err
			}
			if err := json.Unmarshal(send.MessageJSON, &snapshot); err != nil {
				return err
			}
			check = checkQueuedPGP(t.Context(), db, send, snapshot)
			return nil
		})
		return send, snapshot, check
	}
	const refusal = "let AI access sign"

	if _, text, failed := send(nil); !failed || !strings.Contains(text, refusal) {
		t.Fatalf("send without leave: failed = %t, %s", failed, text)
	}

	// A draft whose signing box the owner ticked keeps that choice.
	set("manual", false)
	f.inStore(t, managedMCPAlex, func(db *storage.DB) error {
		id, err := db.GetMessageLocalIDByInternetIDInternal(t.Context(), mailbox.accountID, mailbox.draftID)
		if err != nil {
			return err
		}
		_, err = db.Write().ExecContext(t.Context(), `INSERT INTO pgp_draft_signing VALUES (?)`, strconv.FormatInt(id, 10))
		return err
	})
	draft := map[string]any{"draft_id": mailbox.draftID}
	if _, text, failed := send(draft); !failed || !strings.Contains(text, refusal) {
		t.Fatalf("send a ticked draft without leave: failed = %t, %s", failed, text)
	}

	set("manual", true)
	out, text, failed := send(draft)
	if failed {
		t.Fatalf("send a ticked draft: %s", text)
	}
	queued, snapshot, err := waiting(out.SendID)
	if err != nil || snapshot.PGPFingerprint == "" || !strings.Contains(string(queued.MIMEData), "multipart/signed") {
		t.Fatalf("ticked draft was not queued signed: %v", err)
	}

	// Taking the leave back stops what AI access signed and is still waiting.
	set("manual", false)
	if _, _, err := waiting(out.SendID); err == nil {
		t.Fatal("a waiting message signed by AI access passed after the leave was taken back")
	}
}

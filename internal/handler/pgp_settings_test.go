package handler

import (
	"encoding/json"
	"errors"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/cristianadrielbraun/gofer/internal/auth"
	"github.com/cristianadrielbraun/gofer/internal/i18n"
	"github.com/cristianadrielbraun/gofer/internal/mail/message"
	"github.com/cristianadrielbraun/gofer/internal/netguard"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cristianadrielbraun/gofer/internal/storage"
)

func TestPGPKeyserverPublishesOnlyPublicKeyAndSelectedAddress(t *testing.T) {
	const address = "alex@example.test"
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var data map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&data); err != nil || r.Method != http.MethodPost {
			t.Error("invalid keyserver request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/vks/v1/upload":
			if len(data) != 1 || string(data["keytext"]) != `"public certificate"` {
				t.Errorf("unexpected upload fields: %v", data)
			}
			_, _ = w.Write([]byte(`{"token":"test","key_fpr":"AABB","status":{"alex@example.test":"unpublished","other@example.test":"unpublished"}}`))
		case "/vks/v1/request-verify":
			if len(data) != 2 || string(data["token"]) != `"test"` || string(data["addresses"]) != `["alex@example.test"]` {
				t.Errorf("unexpected verification fields: %v", data)
			}
			_, _ = w.Write([]byte(`{"key_fpr":"AABB","status":{"alex@example.test":"pending"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	defer netguard.UseTransportForTests(server.Client().Transport)()
	result, err := publishPGPKey(t.Context(), server.URL, storage.PGPSigningKey{
		Address: address, Fingerprint: "AABB", Public: "public certificate", Encrypted: []byte("private fixture"),
	})
	if err != nil || result != "pending" || requests.Load() != 2 {
		t.Fatalf("result=%q requests=%d error=%v", result, requests.Load(), err)
	}
}

func TestPGPSettingsAndQueuedDelivery(t *testing.T) {
	h, db := newAccountOwnershipTestHandler(t)
	now := time.Now().UTC()
	if _, err := db.Write().ExecContext(t.Context(), `
		UPDATE users SET status='active', auth_version=1, user_type='webmail' WHERE id='owner'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Write().ExecContext(t.Context(), `
		INSERT INTO auth_system_state (id, initialized, owner_user_id, initialized_at)
		VALUES (1, 1, 'owner', ?) ON CONFLICT(id) DO UPDATE SET initialized=1, owner_user_id='owner'`, now); err != nil {
		t.Fatal(err)
	}
	h.auth = auth.NewManager(&auth.Config{Enabled: true, Mode: auth.ModeManaged, BaseURL: "https://gofer.example"}, db,
		auth.Dependencies{BucketHashKey: []byte("gofer-openpgp-test-bucket-key-123")})
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	stack := h.auth.Middleware(mux)
	session, err := h.auth.CreateAuthenticatedSession(t.Context(), "owner", "test browser", auth.AuthenticationMethodPassword, auth.AssuranceLevelMultiFactor)
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/accounts/victim-account/pgp"
	const address = "owner@example.com"
	request := func(method string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "gofer_session", Value: session.Token})
		rec := httptest.NewRecorder()
		stack.ServeHTTP(rec, req)
		return rec
	}
	page := request(http.MethodGet, nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "return_to=") {
		t.Fatalf("unverified account did not show verification: status=%d", page.Code)
	}
	if ok, err := h.auth.RecordSessionStepUp(t.Context(), "owner", session.ID, auth.AuthenticationMethodPassword); err != nil || !ok {
		t.Fatalf("step-up = %v, %v", ok, err)
	}
	if page = request(http.MethodGet, nil); page.Code != http.StatusOK {
		t.Fatalf("settings status = %d", page.Code)
	}
	token := csrfProofFromForm(t, page.Body.String(), path)
	generate := url.Values{"pgp_action": {"generate"}, "pgp_address": {address}, auth.CSRFFormFieldName: {token}}
	if result := request(http.MethodPost, generate); result.Code != http.StatusOK || !strings.Contains(result.Body.String(), "openpgp") && !strings.Contains(result.Body.String(), "/public?") {
		t.Fatalf("generate status = %d; %s", result.Code, result.Body.String())
	}
	if _, err := db.PGPSigningCertificate(t.Context(), "victim-account", address); err != nil {
		t.Fatal(err)
	}
	foreign := httptest.NewRecorder()
	foreignReq := attackerRequest(httptest.NewRequest(http.MethodGet, path, nil))
	mux.ServeHTTP(foreign, foreignReq)
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("another user could read key settings: %d", foreign.Code)
	}

	ctx := auth.ContextWithUser(t.Context(), &auth.User{ID: "owner"})
	always := url.Values{"pgp_action": {"mode"}, "pgp_mode": {"always"}, auth.CSRFFormFieldName: {token}}
	if result := request(http.MethodPost, always); result.Code != http.StatusOK {
		t.Fatalf("set always status = %d", result.Code)
	}
	outgoing := &message.OutgoingMessage{FromEmail: address, To: []*mail.Address{{Address: "robin@example.test"}}, TextBody: "Synthetic body"}
	send, err := h.queueOutgoingMessage(ctx, "victim-account", 0, "", outgoing, now.Add(time.Hour), true)
	if err != nil {
		t.Fatal(err)
	}
	queued, err := db.GetOutgoingSend(ctx, send.ID)
	if err != nil || !strings.Contains(string(queued.MIMEData), "multipart/signed") {
		t.Fatalf("scheduled message not signed: %v", err)
	}
	var snapshot outgoingMessageSnapshot
	if err := json.Unmarshal(queued.MessageJSON, &snapshot); err != nil || snapshot.PGPFingerprint == "" {
		t.Fatalf("missing fingerprint in scheduled snapshot: %v", err)
	}
	if err := checkQueuedPGP(ctx, db, queued, snapshot); err != nil {
		t.Fatal(err)
	}
	if err := db.RemovePGPSigningKey(ctx, "victim-account", address, snapshot.PGPFingerprint); err != nil {
		t.Fatal(err)
	}
	if err := checkQueuedPGP(ctx, db, queued, snapshot); !errors.Is(err, errPGPSigning) {
		t.Fatalf("removed key did not stop pending delivery: %v", err)
	}
	i18n.RememberUser("owner", i18n.Locale("de"), "", "")
	defer i18n.RememberUser("owner", i18n.English, "", "")
	claimed, err := db.ClaimDueOutgoingSends(ctx, now.Add(2*time.Hour), 1)
	if err != nil || len(claimed) != 1 || claimed[0].ID != queued.ID {
		t.Fatalf("claim signing job: %v, %v", len(claimed), err)
	}
	h.deliverOutgoingSend(ctx, claimed[0])
	failed, err := db.GetOutgoingSend(ctx, send.ID)
	want := i18n.T(i18n.WithLocale(ctx, i18n.Locale("de")), "pgp.sign_failed")
	if err != nil || failed.Status != storage.OutgoingSendFailed || failed.LastError != want {
		t.Fatalf("queued signing failure = %q, %q (%v), want localized failure %q", failed.Status, failed.LastError, err, want)
	}

}

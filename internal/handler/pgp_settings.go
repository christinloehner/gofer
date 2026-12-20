package handler

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/cristianadrielbraun/gofer/internal/auth"
	"github.com/cristianadrielbraun/gofer/internal/config"
	"github.com/cristianadrielbraun/gofer/internal/i18n"
	"github.com/cristianadrielbraun/gofer/internal/mail/message"
	"github.com/cristianadrielbraun/gofer/internal/models"
	"github.com/cristianadrielbraun/gofer/internal/netguard"
	"github.com/cristianadrielbraun/gofer/internal/storage"
	"github.com/cristianadrielbraun/gofer/internal/views"
)

const pgpSettingsPath = "/api/accounts/{id}/pgp"
const pgpKeyserver = "https://keys.openpgp.org"

var errPGPMailbox = errors.New("mailbox not available for OpenPGP")
var errPGPKeyserver = errors.New("OpenPGP keyserver request failed")

func (h *Handler) registerPGPSettings(register func(string, http.HandlerFunc)) {
	register("GET "+pgpSettingsPath, h.handlePGPSettings)
	register("POST "+pgpSettingsPath, h.handlePGPSettings)
	register("GET "+pgpSettingsPath+"/mode", h.handlePGPMode)
	register("GET "+pgpSettingsPath+"/public", h.handlePGPPublicKey)
}

func (h *Handler) withPGPAccount(r *http.Request, fn func(*config.AccountStore, *storage.DB, *models.Account) error) error {
	if h.auth == nil || !h.auth.IsEnabled() {
		return errPGPMailbox
	}
	ctx, owner, id := r.Context(), h.userID(r.Context()), r.PathValue("id")
	open := func(accounts *config.AccountStore, db *storage.DB) error {
		account, err := accounts.GetAccountByIDForUser(ctx, owner, id)
		if err != nil {
			return err
		}
		if account == nil || !account.SupportsPGPSigning() {
			return errPGPMailbox
		}
		return fn(accounts, db, account)
	}
	if h.userAccounts != nil {
		return h.userAccounts.WithAccountForUser(ctx, owner, id, open)
	}
	return open(h.accountStore, h.db)
}

func (h *Handler) handlePGPSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.T(ctx, "server.error.invalid_form_data"), http.StatusBadRequest)
			return
		}
	}
	var view views.PGPSettingsData
	var publish *storage.PGPSigningKey
	err := h.withPGPAccount(r, func(accounts *config.AccountStore, db *storage.DB, account *models.Account) error {
		view.Account = *account
		if h.auth.RequireRecentSecurityStepUp(ctx, auth.GetSessionToken(r)) != nil {
			view.VerifyURL = mcpVerifyURL("/settings/accounts")
		}
		address := strings.ToLower(strings.TrimSpace(r.PostFormValue("pgp_address")))
		view.Addresses = []string{strings.ToLower(account.Email)}
		identities, err := db.ListAccountIdentities(ctx, h.userID(ctx), account.ID)
		if err != nil {
			return err
		}
		for _, identity := range identities {
			email := strings.ToLower(identity.Email)
			if identity.Usable() && !slices.Contains(view.Addresses, email) {
				view.Addresses = append(view.Addresses, email)
			}
		}

		if r.Method == http.MethodPost && view.VerifyURL == "" {
			action := r.PostFormValue("pgp_action")
			if action == "mode" {
				mode := r.PostFormValue("pgp_mode")
				if !slices.Contains([]string{"off", "manual", "always"}, mode) {
					view.Error = "pgp.action_failed"
				} else if err := db.SetPGPSigningMode(ctx, account.ID, mode); err != nil {
					return err
				}
			} else if action == "ai" {
				if err := db.SetPGPAISigning(ctx, account.ID, r.PostFormValue("pgp_ai") == "1"); err != nil {
					return err
				}
			} else if action == "remove" {
				if err := db.RemovePGPSigningKey(ctx, account.ID, address, r.PostFormValue("pgp_fingerprint")); err != nil {
					view.Error = "pgp.action_failed"
				}
			} else if !slices.Contains(view.Addresses, address) {
				view.Error = "pgp.invalid_address"
			} else {
				switch action {
				case "generate", "import":
					armored := strings.TrimSpace(r.PostFormValue("pgp_private"))
					if action == "import" && (armored == "" || len(armored) > 128<<10) {
						view.Error = "pgp.invalid_key"
						break
					}
					if action == "generate" {
						armored = ""
					}
					passphrase := []byte(r.PostFormValue("pgp_passphrase"))
					fingerprint, public, private, err := message.PreparePGPSigningKey(account.FromName(), address, armored, passphrase)
					clear(passphrase)
					defer clear(private)
					if err != nil {
						view.Error = "pgp.invalid_key"
						break
					}
					key := storage.PGPSigningKey{Address: address, Fingerprint: fingerprint, Public: public}
					if err := accounts.AddPGPSigningKey(ctx, h.userID(ctx), account.ID, key, private); err != nil {
						view.Error = "pgp.add_failed"
					}
				case "publish":
					keys, err := db.PGPSigningKeys(ctx, account.ID)
					if err != nil {
						return err
					}
					for _, key := range keys {
						if key.Address == address && key.Fingerprint == r.PostFormValue("pgp_fingerprint") {
							publish = &key
							break
						}
					}
					if publish == nil {
						view.Error = "pgp.action_failed"
					}
				default:
					view.Error = "pgp.action_failed"
				}
			}
		}

		view.Mode, err = db.PGPSigningMode(ctx, account.ID)
		if err != nil {
			return err
		}
		view.AISigning, err = db.PGPAISigning(ctx, account.ID)
		if err != nil {
			return err
		}
		view.Keys, err = db.PGPSigningKeys(ctx, account.ID)
		return err
	})
	if err != nil {
		writePGPSettingsError(w, r, err)
		return
	}
	if publish != nil {
		status, err := publishPGPKey(ctx, pgpKeyserver, *publish)
		if err != nil {
			view.Error = "pgp.publish_failed"
		} else {
			err = h.withPGPAccount(r, func(_ *config.AccountStore, db *storage.DB, account *models.Account) error {
				return db.SetPGPPublishStatus(ctx, account.ID, *publish, status)
			})
			if err != nil {
				view.Error = "pgp.action_failed"
			}
			for index := range view.Keys {
				if view.Keys[index].Address == publish.Address && view.Keys[index].Fingerprint == publish.Fingerprint {
					view.Keys[index].Status = status
				}
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodGet {
		_ = views.PGPSettingsDialog(view).Render(ctx, w)
	} else {
		_ = views.PGPSettingsPanel(view).Render(ctx, w)
	}
}

func (h *Handler) handlePGPMode(w http.ResponseWriter, r *http.Request) {
	var mode string
	err := h.withPGPAccount(r, func(_ *config.AccountStore, db *storage.DB, account *models.Account) error {
		var err error
		mode, err = db.PGPSigningMode(r.Context(), account.ID)
		return err
	})
	if err != nil {
		writePGPSettingsError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"mode": mode})
}

func (h *Handler) handlePGPPublicKey(w http.ResponseWriter, r *http.Request) {
	var public string
	err := h.withPGPAccount(r, func(_ *config.AccountStore, db *storage.DB, account *models.Account) error {
		keys, err := db.PGPSigningKeys(r.Context(), account.ID)
		if err != nil {
			return err
		}
		for _, key := range keys {
			if key.Address == r.URL.Query().Get("address") && key.Fingerprint == r.URL.Query().Get("fingerprint") {
				public = key.Public
				return nil
			}
		}
		return sql.ErrNoRows
	})
	if err != nil {
		writePGPSettingsError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Content-Disposition", `attachment; filename="openpgp-public.asc"`)
	_, _ = io.WriteString(w, public)
}

func writePGPSettingsError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errPGPMailbox) || errors.Is(err, sql.ErrNoRows) || errors.Is(err, storage.ErrAccountRoute) {
		http.NotFound(w, r)
		return
	}
	http.Error(w, i18n.T(r.Context(), "pgp.action_failed"), http.StatusInternalServerError)
}

func publishPGPKey(ctx context.Context, origin string, key storage.PGPSigningKey) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client := &http.Client{Transport: netguard.NewHTTPTransport(nil), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	type response struct {
		Token       string            `json:"token"`
		Fingerprint string            `json:"key_fpr"`
		Status      map[string]string `json:"status"`
	}
	call := func(path string, payload any) (response, error) {
		data, err := json.Marshal(payload)
		if err != nil {
			return response{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(data))
		if err != nil {
			return response{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		reply, err := client.Do(req)
		if err != nil {
			return response{}, err
		}
		defer reply.Body.Close()
		if reply.StatusCode != http.StatusOK {
			return response{}, errPGPKeyserver
		}
		var status response
		err = json.NewDecoder(io.LimitReader(reply.Body, 64<<10)).Decode(&status)
		if err != nil || !strings.EqualFold(status.Fingerprint, key.Fingerprint) {
			return response{}, errPGPKeyserver
		}
		return status, nil
	}
	uploaded, err := call("/vks/v1/upload", map[string]string{"keytext": key.Public})
	if err != nil {
		return "", err
	}
	for email, status := range uploaded.Status {
		if !strings.EqualFold(email, key.Address) {
			continue
		}
		if status == "published" || status == "pending" {
			return status, nil
		}
		if status != "unpublished" || uploaded.Token == "" {
			break
		}
		verified, err := call("/vks/v1/request-verify", map[string]any{"token": uploaded.Token, "addresses": []string{email}})
		if err == nil && (verified.Status[email] == "pending" || verified.Status[email] == "published") {
			return verified.Status[email], nil
		}
		break
	}
	return "", errPGPKeyserver
}

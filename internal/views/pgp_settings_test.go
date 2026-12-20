package views

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cristianadrielbraun/gofer/internal/auth"
	"github.com/cristianadrielbraun/gofer/internal/models"
	"github.com/cristianadrielbraun/gofer/internal/storage"
)

func TestPGPSettingsUseSettingsPickerAndConfirmationDialogs(t *testing.T) {
	var html bytes.Buffer
	data := PGPSettingsData{
		Account:   models.Account{ID: "test-mail", Email: "alex@example.test"},
		Mode:      "manual",
		Keys:      []storage.PGPSigningKey{{Address: "alex@example.test", Fingerprint: "AABB"}},
		Addresses: []string{"alex@example.test", "work@example.test"},
	}
	if err := PGPSettingsDialog(data).Render(t.Context(), &html); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`mobile-sheet`, `settings-select-menu`, `name="pgp_mode"`,
		`data-data-dialog-scroll`, `data-data-dialog-footer`,
		`data-templ-controls="pgp-remove-0"`, `data-templ-controls="pgp-publish-0"`,
		`data-templ-controls="pgp-import-1"`,
	} {
		if !strings.Contains(html.String(), want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, unwanted := range []string{"<select", "<details", "hx-confirm"} {
		if strings.Contains(html.String(), unwanted) {
			t.Errorf("found %s", unwanted)
		}
	}
}

func TestPGPSettingsMenuOnlyForSignedInMailAccounts(t *testing.T) {
	for _, test := range []struct {
		provider string
		mode     auth.Mode
		visible  bool
	}{
		{"imap", auth.ModeManaged, true}, {"jmap", auth.ModeManaged, true},
		{"gmail", auth.ModePersonal, true}, {"outlook", auth.ModePersonal, true},
		{"dav", auth.ModeManaged, false}, {"local", auth.ModeManaged, false},
		{"imap", auth.ModeOpen, false},
	} {
		var html bytes.Buffer
		ctx := auth.ContextWithMode(t.Context(), test.mode)
		account := models.Account{ID: "test-mail", Provider: test.provider, Email: "alex@example.test"}
		if err := SettingsAccountActionsMenu(account).Render(ctx, &html); err != nil {
			t.Fatal(err)
		}
		if visible := strings.Contains(html.String(), "/api/accounts/test-mail/pgp"); visible != test.visible {
			t.Errorf("provider %s, auth mode %s: visible = %v, want %v", test.provider, test.mode, visible, test.visible)
		}
	}
}

// A dialog that opens by itself moves to the end of the page before htmx has
// bound its forms, which then post as plain forms or not at all. settings.js
// opens this one once the swap has settled.
func TestPGPSettingsDialogWaitsForHtmxBeforeOpening(t *testing.T) {
	var html bytes.Buffer
	data := PGPSettingsData{Account: models.Account{ID: "test-mail", Email: "alex@example.test"}, Mode: "off"}
	if err := PGPSettingsDialog(data).Render(t.Context(), &html); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html.String(), "data-templ-default-open") {
		t.Error("the dialog opens before its forms are bound")
	}
}

// A boosted link would swap the page behind the open dialog, which stays on
// top of the page it was meant to show.
func TestPGPSettingsVerifyLinkLeavesTheDialog(t *testing.T) {
	var html bytes.Buffer
	data := PGPSettingsData{Account: models.Account{ID: "test-mail"}, Mode: "off", VerifyURL: "/settings/security"}
	if err := PGPSettingsDialog(data).Render(t.Context(), &html); err != nil {
		t.Fatal(err)
	}
	link := html.String()[strings.Index(html.String(), `href="/settings/security"`):]
	start := strings.LastIndex(html.String()[:len(html.String())-len(link)], "<a ")
	tag := html.String()[start:]
	if !strings.Contains(tag[:strings.Index(tag, ">")], `hx-boost="false"`) {
		t.Error("the verification link is boosted")
	}
}

// Every settings card has a title and says what it is for.
func TestPGPSettingsCardsAreDescribed(t *testing.T) {
	var html bytes.Buffer
	data := PGPSettingsData{
		Account:   models.Account{ID: "test-mail"},
		Mode:      "off",
		Keys:      []storage.PGPSigningKey{{Address: "alex@example.test", Fingerprint: "AABB"}},
		Addresses: []string{"alex@example.test", "work@example.test"},
	}
	if err := PGPSettingsDialog(data).Render(t.Context(), &html); err != nil {
		t.Fatal(err)
	}
	cards := strings.Split(html.String(), `<div class="settings-card`)[1:]
	if len(cards) != 3 {
		t.Fatalf("cards = %d, want 3", len(cards))
	}
	for i, card := range cards {
		head, _, _ := strings.Cut(card, "settings-row")
		if !strings.Contains(head, "</h3>") || !strings.Contains(head, "<p ") {
			t.Errorf("card %d has no description", i)
		}
	}
}

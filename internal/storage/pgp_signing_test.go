package storage

import "testing"

func TestPGPSigningMigration(t *testing.T) {
	db := sharedMigrationFixture(t)
	migrationFixtureSQL(t, db, `DROP TABLE pgp_signing_keys; DROP TABLE pgp_signing_settings; DROP TABLE pgp_draft_signing; DELETE FROM schema_version; INSERT INTO schema_version(version) VALUES(170)`)
	for range 2 {
		if err := migrateV170ToV171(db.Write()); err != nil {
			t.Fatal(err)
		}
	}
	var version int
	if err := db.Read().QueryRow(`SELECT MAX(version) FROM schema_version`).Scan(&version); err != nil || version != 171 {
		t.Fatalf("schema version = %d (%v)", version, err)
	}
	for _, table := range []string{"pgp_signing_keys", "pgp_signing_settings", "pgp_draft_signing"} {
		var rows int
		if err := db.Read().QueryRow("SELECT COUNT(*) FROM " + table).Scan(&rows); err != nil || rows != 0 {
			t.Fatalf("%s: rows = %d (%v)", table, rows, err)
		}
	}
}

func TestPGPSigningMigrationCopiesOnlyTheMailboxOwnersData(t *testing.T) {
	source := sharedMigrationFixture(t)
	migrationFixtureSQL(t, source, `
		INSERT INTO pgp_signing_settings VALUES ('alice-mail', 'manual', 1), ('bob-mail', 'always', 0);
		INSERT INTO pgp_signing_keys VALUES
			('alice-mail','alex@example.test','AABB','public fixture',x'0102','pending'),
			('bob-mail','robin@example.test','CCDD','other fixture',x'0304','published');
		INSERT INTO pgp_draft_signing SELECT id FROM messages WHERE account_id='alice-mail';`)
	report := migrationCopyReport(t, source)
	path := source.Path()
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"", "alice", "bob"} {
		dest := migrationCopyDestination(t, owner)
		if err := copyUserStorageMigrationRows(t.Context(), path, dest, report, owner); err != nil {
			t.Fatal(err)
		}
		var keys, modes, drafts int
		err := dest.Read().QueryRow(`SELECT (SELECT COUNT(*) FROM pgp_signing_keys),
			(SELECT COUNT(*) FROM pgp_signing_settings), (SELECT COUNT(*) FROM pgp_draft_signing)`).Scan(&keys, &modes, &drafts)
		if err != nil {
			t.Fatal(err)
		}
		switch owner {
		case "":
			if keys != 0 || modes != 0 || drafts != 0 {
				t.Fatalf("central database received key, mode or draft rows: %d %d %d", keys, modes, drafts)
			}
		case "alice":
			if keys != 1 || modes != 1 || drafts != 1 {
				t.Fatalf("Alex database key, mode and draft counts: %d %d %d", keys, modes, drafts)
			}
			key, err := dest.PGPSigningKeyFor(t.Context(), "alice-mail", "alex@example.test")
			if err != nil || key.Fingerprint != "AABB" || key.Public != "public fixture" || string(key.Encrypted) != "\x01\x02" {
				t.Fatalf("copied key does not match the source: %v", err)
			}
			if allowed, err := dest.PGPAISigning(t.Context(), "alice-mail"); err != nil || !allowed {
				t.Fatalf("copied AI signing choice = %t, err = %v", allowed, err)
			}
			certificate, err := dest.PGPSigningCertificate(t.Context(), "alice-mail", "alex@example.test")
			if err != nil || certificate.Status != "pending" {
				t.Fatalf("copied publication status = %q, err = %v", certificate.Status, err)
			}
		case "bob":
			if keys != 1 || modes != 1 || drafts != 0 {
				t.Fatalf("Robin database key, mode and draft counts: %d %d %d", keys, modes, drafts)
			}
		}
	}
}

func TestPGPDraftReadFailureDoesNotLookUnsigned(t *testing.T) {
	db := sharedMigrationFixture(t)
	migrationFixtureSQL(t, db, `DROP TABLE pgp_draft_signing`)
	if _, err := db.DraftPGPSign(t.Context(), "1"); err == nil {
		t.Fatal("a missing signing table looked like an unsigned draft")
	}
}

func TestPGPAISigningIsOffUntilChosen(t *testing.T) {
	db := sharedMigrationFixture(t)
	check := func(wantAllowed bool, wantMode string) {
		t.Helper()
		allowed, err := db.PGPAISigning(t.Context(), "alice-mail")
		if err != nil || allowed != wantAllowed {
			t.Fatalf("AI signing = %t (%v), want %t", allowed, err, wantAllowed)
		}
		mode, err := db.PGPSigningMode(t.Context(), "alice-mail")
		if err != nil || mode != wantMode {
			t.Fatalf("mode = %q (%v), want %q", mode, err, wantMode)
		}
	}
	check(false, "off")
	if err := db.SetPGPAISigning(t.Context(), "alice-mail", true); err != nil {
		t.Fatal(err)
	}
	check(true, "off")
	if err := db.SetPGPSigningMode(t.Context(), "alice-mail", "always"); err != nil {
		t.Fatal(err)
	}
	check(true, "always")
	if err := db.SetPGPAISigning(t.Context(), "alice-mail", false); err != nil {
		t.Fatal(err)
	}
	check(false, "always")
}

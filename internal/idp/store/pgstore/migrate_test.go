// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package pgstore

import "testing"

func TestPendingMigrations(t *testing.T) {
	all, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) == 0 {
		t.Fatal("no embedded migrations")
	}
	for i := 1; i < len(all); i++ {
		if all[i].version <= all[i-1].version {
			t.Fatalf("migrations not strictly ordered: %s after %s", all[i].name, all[i-1].name)
		}
	}
	if got := pendingMigrations(all, nil); len(got) != len(all) {
		t.Errorf("fresh database: %d pending, want %d", len(got), len(all))
	}
	applied := map[int]bool{}
	for _, m := range all[:len(all)-1] {
		applied[m.version] = true
	}
	got := pendingMigrations(all, applied)
	if len(got) != 1 || got[0] != all[len(all)-1] {
		t.Errorf("one behind: pending = %v", got)
	}
	applied[all[len(all)-1].version] = true
	if got := pendingMigrations(all, applied); len(got) != 0 {
		t.Errorf("current schema: pending = %v", got)
	}
}

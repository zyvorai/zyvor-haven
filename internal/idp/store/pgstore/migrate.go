// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package pgstore

import (
	"context"
	"embed"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// migrationLockID is the pg advisory lock key serializing migrations across
// replicas ("haveniDP" as an int64).
const migrationLockID int64 = 0x68617665_6e694450

type migration struct {
	version int
	name    string
}

// loadMigrations lists the embedded migrations in version order.
func loadMigrations() ([]migration, error) {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	var migs []migration
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".sql") {
			continue
		}
		num, _, ok := strings.Cut(name, "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil {
			return nil, fmt.Errorf("pgstore: bad migration name %q", name)
		}
		migs = append(migs, migration{v, name})
	}
	sort.Slice(migs, func(i, j int) bool { return migs[i].version < migs[j].version })
	return migs, nil
}

// pendingMigrations returns the migrations whose version is not in applied.
func pendingMigrations(all []migration, applied map[int]bool) []migration {
	var out []migration
	for _, m := range all {
		if !applied[m.version] {
			out = append(out, m)
		}
	}
	return out
}

// Migrate applies every pending migration in one transaction guarded by a
// transaction-scoped advisory lock, so concurrent replicas are safe: the
// losers block, then find nothing left to do.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error { return migrate(ctx, pool, nil) }

// migrate is Migrate with progress logging. Nothing is logged when the schema
// is already current. On a first start the listener only opens afterwards, so
// these lines are the only sign of life while a slow disk works through them.
func migrate(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) error {
	migs, err := loadMigrations()
	if err != nil {
		return err
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLockID); err != nil {
			return fmt.Errorf("pgstore: migration lock: %w", err)
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
			version    integer PRIMARY KEY,
			name       text NOT NULL,
			applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
			return fmt.Errorf("pgstore: schema_migrations: %w", err)
		}
		rows, err := tx.Query(ctx, `SELECT version FROM schema_migrations`)
		if err != nil {
			return err
		}
		applied := map[int]bool{}
		for rows.Next() {
			var v int
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return err
			}
			applied[v] = true
		}
		if err := rows.Err(); err != nil {
			return err
		}
		pending := pendingMigrations(migs, applied)
		if len(pending) == 0 {
			return nil
		}
		start := time.Now()
		log.Info(fmt.Sprintf("migrating schema: %d pending", len(pending)), "pending", len(pending))
		for i, m := range pending {
			t0 := time.Now()
			body, err := migrationFS.ReadFile("migrations/" + m.name)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(body)); err != nil {
				return fmt.Errorf("pgstore: migration %s: %w", m.name, err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1,$2)`, m.version, m.name); err != nil {
				return err
			}
			log.Info(fmt.Sprintf("migration applied (%d/%d): %s", i+1, len(pending), m.name),
				"migration", m.name, "took", time.Since(t0).Round(time.Millisecond).String())
		}
		log.Info(fmt.Sprintf("migrations done in %s", time.Since(start).Round(time.Millisecond)),
			"applied", len(pending))
		return nil
	})
}

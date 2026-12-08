package main

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"
)

func openDatabase(dsn string) (*bun.DB, error) {
	sqldb := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn)))
	db := bun.NewDB(sqldb, pgdialect.New())

	if err := db.PingContext(context.Background()); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	return db, nil
}

func createTables(ctx context.Context, db *bun.DB) error {
	models := []any{
		(*User)(nil),
		(*Friendship)(nil),
		(*Block)(nil),
		(*Chat)(nil),
		(*ChatMember)(nil),
		(*ChatEpochKey)(nil),
		(*Message)(nil),
		(*AdminAuditLog)(nil),
	}

	for _, model := range models {
		if _, err := db.NewCreateTable().
			Model(model).
			IfNotExists().
			WithForeignKeys().
			Exec(ctx); err != nil {
			return fmt.Errorf("create %T table: %w", model, err)
		}
	}

	return nil
}

func ensureBlockUniqueIndex(ctx context.Context, db *bun.DB) error {
	if _, err := db.ExecContext(ctx, `
		CREATE UNIQUE INDEX IF NOT EXISTS blocks_blocker_blocked_idx
		ON blocks (blocker_id, blocked_id)
	`); err != nil {
		return fmt.Errorf("create block uniqueness index: %w", err)
	}
	return nil
}

// ensureEmailDiscoverySchema adds the opt-in email discoverability setting to
// databases created before it existed. Existing accounts stay hidden.
func ensureEmailDiscoverySchema(ctx context.Context, db *bun.DB) error {
	if _, err := db.ExecContext(ctx,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS email_discoverable boolean NOT NULL DEFAULT false`); err != nil {
		return fmt.Errorf("add email discoverability setting: %w", err)
	}
	return nil
}

// ensureGroupSchema adds the group columns to databases created before groups
// existed. CREATE TABLE IF NOT EXISTS does not add columns to existing tables.
func ensureGroupSchema(ctx context.Context, db *bun.DB) error {
	statements := []string{
		`ALTER TABLE chats ADD COLUMN IF NOT EXISTS encrypted_info varchar`,
		`ALTER TABLE chats ADD COLUMN IF NOT EXISTS info_nonce varchar`,
		`ALTER TABLE chats ADD COLUMN IF NOT EXISTS info_signature varchar`,
		`ALTER TABLE chats ADD COLUMN IF NOT EXISTS info_epoch bigint`,
		`ALTER TABLE chats ADD COLUMN IF NOT EXISTS info_updated_by uuid`,
		`ALTER TABLE chats ADD COLUMN IF NOT EXISTS rotation_required boolean NOT NULL DEFAULT false`,
		`ALTER TABLE chat_members ADD COLUMN IF NOT EXISTS joined_epoch bigint NOT NULL DEFAULT 1`,
		`CREATE INDEX IF NOT EXISTS chat_members_user_active_idx ON chat_members (user_id) WHERE left_at IS NULL`,
	}
	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("update group schema: %w", err)
		}
	}
	return nil
}

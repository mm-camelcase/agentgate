package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	sqlitedriver "modernc.org/sqlite"
	sqlitelib "modernc.org/sqlite/lib"
)

const (
	defaultQueryLimit = 50
	maxQueryLimit     = 500

	// maxWALAttempts bounds enableWAL. Each attempt first waits its turn for
	// the write lock, so more than a few means something else is wrong.
	maxWALAttempts = 100
)

type Store struct {
	db *sql.DB
	mu sync.Mutex
}

func Open(ctx context.Context, path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("open sqlite store: path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create sqlite data dir: %w", err)
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	store := &Store{db: db}
	if err := store.configure(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if err := store.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) configure(ctx context.Context) error {
	// busy_timeout comes first, so every later statement waits for a lock held
	// by another process instead of failing at once.
	if err := s.pragma(ctx, "PRAGMA busy_timeout=5000"); err != nil {
		return err
	}
	if err := s.enableWAL(ctx); err != nil {
		return err
	}
	return s.pragma(ctx, "PRAGMA foreign_keys=ON")
}

func (s *Store) pragma(ctx context.Context, pragma string) error {
	if _, err := s.db.ExecContext(ctx, pragma); err != nil {
		return fmt.Errorf("configure sqlite %q: %w", pragma, err)
	}
	return nil
}

// enableWAL switches the database to WAL, which only the first process to open
// a new database really does. For that switch SQLite takes a read lock and then
// upgrades it. If another process holds the write lock, SQLite reports busy
// without using busy_timeout, because two waiting upgraders would deadlock. So
// wait for the write lock in a fresh transaction, which does use busy_timeout,
// and ask again. Once any process has switched, this is only a read.
func (s *Store) enableWAL(ctx context.Context) error {
	for attempt := 1; ; attempt++ {
		err := s.pragma(ctx, "PRAGMA journal_mode=WAL")
		if err == nil || !isBusy(err) || attempt == maxWALAttempts {
			return err
		}
		if err := s.waitForWriter(ctx); err != nil {
			return err
		}
	}
}

// waitForWriter returns once no other process holds the write lock.
func (s *Store) waitForWriter(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("open sqlite connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("wait for sqlite writer: %w", err)
	}
	if _, err := conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		return fmt.Errorf("release sqlite write lock: %w", err)
	}
	return nil
}

func isBusy(err error) bool {
	var sqliteErr *sqlitedriver.Error
	// The low byte is the primary code; the rest says which kind of busy.
	return errors.As(err, &sqliteErr) && sqliteErr.Code()&0xff == sqlitelib.SQLITE_BUSY
}

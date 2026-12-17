package postgres

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/goto/guardian/internal/store"
	auditrepo "github.com/goto/salt/audit/repositories"
	"github.com/jackc/pgx/v5"
	pg "gorm.io/driver/postgres"
	"gorm.io/gorm"
)

//go:embed migrations/*.sql
var fs embed.FS

type Store struct {
	db *gorm.DB

	config *store.Config
}

func NewStore(c *store.Config) (*Store, error) {
	dsn := fmt.Sprintf(
		"host=%s user=%s dbname=%s port=%s sslmode=%s password=%s",
		c.Host,
		c.User,
		c.Name,
		c.Port,
		c.SslMode,
		c.Password,
	)

	gormDB, err := gorm.Open(pg.Open(dsn), &gorm.Config{})
	if err != nil {
		log.Panic(err)
	}
	if strings.ToLower(c.LogLevel) == "debug" {
		gormDB = gormDB.Debug()
	}

	// Get generic database object sql.DB to use its functions
	sqlDB, err := gormDB.DB()
	if err != nil {
		log.Panic(err)
	}

	// set connection pool settings only if user provided them
	// otherwise default to gorm settings
	if c.MaxIdleConns != 0 {
		sqlDB.SetMaxIdleConns(c.MaxIdleConns)
	}

	if c.MaxOpenConns != 0 {
		sqlDB.SetMaxOpenConns(c.MaxOpenConns)
	}

	if c.ConnMaxLifetimeInMs != 0 {
		sqlDB.SetConnMaxLifetime(time.Duration(c.ConnMaxLifetimeInMs) * time.Millisecond)
	}

	if c.ConnMaxIdleTimeInMs != 0 {
		sqlDB.SetConnMaxIdleTime(time.Duration(c.ConnMaxIdleTimeInMs) * time.Millisecond)
	}

	return &Store{gormDB, c}, nil
}

func (s *Store) DB() *gorm.DB {
	return s.db
}

func (s *Store) WithGrantReuseLock(ctx context.Context, key string, run func() error) error {
	// A dedicated session holds the lock while the child appeal uses the normal pool.
	conn, err := pgx.Connect(ctx, toConnectionString(s.config))
	if err != nil {
		return fmt.Errorf("opening grant reuse lock connection: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("starting grant reuse lock transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", key); err != nil {
		return fmt.Errorf("acquiring grant reuse lock: %w", err)
	}
	return run()
}

func (s *Store) Migrate() error {
	// audit logs migrations
	db, err := s.db.DB()
	if err != nil {
		return err
	}
	auditRepo := auditrepo.NewPostgresRepository(db)
	if err := auditRepo.Init(context.TODO()); err != nil {
		return err
	}

	// guardian migrations
	iofsDriver, err := iofs.New(fs, "migrations")
	if err != nil {
		return err
	}
	m, err := migrate.NewWithSourceInstance("iofs", iofsDriver, toConnectionString(s.config))
	if err != nil {
		return err
	}

	if err := m.Up(); err != nil {
		if errors.Is(err, migrate.ErrNoChange) {
			log.Println("migration schema version is up to date")
			return nil
		}
		return err
	}

	return nil
}

func toConnectionString(c *store.Config) string {
	pgURL := &url.URL{
		Scheme: "postgres",
		Host:   net.JoinHostPort(c.Host, c.Port),
		User:   url.UserPassword(c.User, c.Password),
		Path:   c.Name,
	}
	q := pgURL.Query()
	if c.SslMode != "" {
		q.Add("sslmode", c.SslMode)
	}
	pgURL.RawQuery = q.Encode()

	return pgURL.String()
}

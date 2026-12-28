package auth

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/crusty0530/Dumpd/internal/platform/database"
	"github.com/jackc/pgx/v5/pgtype"
)

func openTestRepository(t *testing.T) *Repository {
	t.Helper()

	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := database.Connect(ctx, dbURL)
	if err != nil {
		t.Fatalf("connect to test database: %v", err)
	}

	t.Cleanup(pool.Close)

	if _, err := pool.Exec(context.Background(), "TRUNCATE TABLE users CASCADE"); err != nil {
		t.Fatalf("clean test users: %v", err)
	}

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "TRUNCATE TABLE users CASCADE")
	})

	return NewRepository(pool)
}

func TestCreateUserPersistsUser(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()

	user, err := repository.CreateUser(ctx, "integration_user", "integration@example.com", "hashed-password")
	if err != nil {
		t.Fatalf("CreateUser returned an unexpected error: %v", err)
	}

	if !user.ID.Valid {
		t.Fatal("CreateUser returned an invalid UUID")
	}
	if user.Username != "integration_user" {
		t.Errorf("username = %q, want %q", user.Username, "integration_user")
	}
	if user.Email != "integration@example.com" {
		t.Errorf("email = %q, want %q", user.Email, "integration@example.com")
	}
	if user.PasswordHash != "hashed-password" {
		t.Errorf("password hash = %q, want %q", user.PasswordHash, "hashed-password")
	}
	if user.CreatedAt.IsZero() {
		t.Fatal("CreateUser returned a zero created-at timestamp")
	}
}

func TestCreateUserRejectsUppercaseUsername(t *testing.T) {
	repository := openTestRepository(t)

	_, err := repository.CreateUser(context.Background(), "Uppercase", "valid@example.com", "hash")
	if err == nil {
		t.Fatal("CreateUser returned no error for an uppercase username")
	}
}

func TestCreateUserRejectsUsernameContainingAtSign(t *testing.T) {
	repository := openTestRepository(t)

	_, err := repository.CreateUser(context.Background(), "user@example", "valid@example.com", "hash")
	if err == nil {
		t.Fatal("CreateUser returned no error for a username containing @")
	}
}

func TestCreateUserRejectsShortUsername(t *testing.T) {
	repository := openTestRepository(t)

	_, err := repository.CreateUser(context.Background(), "ab", "valid@example.com", "hash")
	if err == nil {
		t.Fatal("CreateUser returned no error for a username shorter than 3 characters")
	}
}

func TestCreateUserRejectsDuplicateUsername(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()

	if _, err := repository.CreateUser(ctx, "duplicate_user", "first@example.com", "hash"); err != nil {
		t.Fatalf("create initial user: %v", err)
	}

	_, err := repository.CreateUser(ctx, "duplicate_user", "second@example.com", "hash")
	if !errors.Is(err, ErrUsernameTaken) {
		t.Errorf("CreateUser error = %v, want %v", err, ErrUsernameTaken)
	}
}

func TestCreateUserRejectsDuplicateEmail(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()

	if _, err := repository.CreateUser(ctx, "first_user", "duplicate@example.com", "hash"); err != nil {
		t.Fatalf("create initial user: %v", err)
	}

	_, err := repository.CreateUser(ctx, "second_user", "duplicate@example.com", "hash")
	if !errors.Is(err, ErrEmailTaken) {
		t.Errorf("CreateUser error = %v, want %v", err, ErrEmailTaken)
	}
}

func TestFindUserByUsername(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()

	created, err := repository.CreateUser(ctx, "lookup_user", "lookup@example.com", "hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	found, err := repository.FindUserByUsername(ctx, "lookup_user")
	if err != nil {
		t.Fatalf("FindUserByUsername returned an unexpected error: %v", err)
	}
	if found.ID != created.ID || found.Username != created.Username || found.Email != created.Email {
		t.Errorf("FindUserByUsername returned %+v, want user %+v", found, created)
	}
}

func TestFindUserByEmail(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()

	created, err := repository.CreateUser(ctx, "lookup_user", "lookup@example.com", "hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	found, err := repository.FindUserByEmail(ctx, "lookup@example.com")
	if err != nil {
		t.Fatalf("FindUserByEmail returned an unexpected error: %v", err)
	}
	if found.ID != created.ID || found.Username != created.Username || found.Email != created.Email {
		t.Errorf("FindUserByEmail returned %+v, want user %+v", found, created)
	}
}

func TestFindUserByID(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()

	created, err := repository.CreateUser(ctx, "id_lookup_user", "id-lookup@example.com", "hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	found, err := repository.FindUserByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("FindUserByID returned an unexpected error: %v", err)
	}
	if found.ID != created.ID || found.Username != created.Username || found.Email != created.Email {
		t.Errorf("FindUserByID returned %+v, want user %+v", found, created)
	}
}

func TestFindUserByUnknownID(t *testing.T) {
	repository := openTestRepository(t)
	unknownID := pgtype.UUID{Bytes: [16]byte{1}, Valid: true}

	_, err := repository.FindUserByID(context.Background(), unknownID)
	if !errors.Is(err, ErrUserNotFound) {
		t.Errorf("FindUserByID error = %v, want %v", err, ErrUserNotFound)
	}
}

func TestFindUserByUnknownUsername(t *testing.T) {
	repository := openTestRepository(t)

	_, err := repository.FindUserByUsername(context.Background(), "unknown_user")
	if !errors.Is(err, ErrUserNotFound) {
		t.Errorf("FindUserByUsername error = %v, want %v", err, ErrUserNotFound)
	}
}

func TestFindUserByUnknownEmail(t *testing.T) {
	repository := openTestRepository(t)

	_, err := repository.FindUserByEmail(context.Background(), "unknown@example.com")
	if !errors.Is(err, ErrUserNotFound) {
		t.Errorf("FindUserByEmail error = %v, want %v", err, ErrUserNotFound)
	}
}

func TestFindUserByUsernameReturnsDatabaseError(t *testing.T) {
	repository := openTestRepository(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := repository.FindUserByUsername(ctx, "lookup_user")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("FindUserByUsername error = %v, want an error wrapping %v", err, context.Canceled)
	}
	if errors.Is(err, ErrUserNotFound) {
		t.Errorf("FindUserByUsername error = %v, want a database error rather than ErrUserNotFound", err)
	}
}

func TestFindUserByEmailReturnsDatabaseError(t *testing.T) {
	repository := openTestRepository(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := repository.FindUserByEmail(ctx, "lookup@example.com")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("FindUserByEmail error = %v, want an error wrapping %v", err, context.Canceled)
	}
	if errors.Is(err, ErrUserNotFound) {
		t.Errorf("FindUserByEmail error = %v, want a database error rather than ErrUserNotFound", err)
	}
}
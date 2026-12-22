package auth

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/crusty0530/Dumpd/internal/platform/database"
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
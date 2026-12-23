package auth

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

func createSessionTestUser(t *testing.T, repository *Repository) User {
	t.Helper()

	user, err := repository.CreateUser(
		context.Background(),
		"session_"+time.Now().Format("150405.000000000"),
		"session_"+time.Now().Format("150405.000000000")+"@example.com",
		"hash",
	)
	if err != nil {
		t.Fatalf("create session test user: %v", err)
	}
	return user
}

func TestCreateSession(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()
	user := createSessionTestUser(t, repository)
	tokenHash := []byte("create-session-token")

	session, err := repository.CreateSession(ctx, tokenHash, user.ID)
	if err != nil {
		t.Fatalf("CreateSession returned an unexpected error: %v", err)
	}
	if !bytes.Equal(session.TokenHash, tokenHash) {
		t.Errorf("token hash = %q, want %q", session.TokenHash, tokenHash)
	}
	if session.UserID != user.ID {
		t.Errorf("user ID = %v, want %v", session.UserID, user.ID)
	}
	if session.CreatedAt.IsZero() {
		t.Fatal("CreateSession returned a zero created-at timestamp")
	}
	if session.LastUsedAt.IsZero() {
		t.Fatal("CreateSession returned a zero last-used-at timestamp")
	}
}

func TestCreateSessionForUnknownUser(t *testing.T) {
	repository := openTestRepository(t)
	unknownUserID := pgtype.UUID{
		Bytes: [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Valid: true,
	}

	_, err := repository.CreateSession(context.Background(), []byte("unknown-user-session"), unknownUserID)
	if !errors.Is(err, ErrUserNotFound) {
		t.Errorf("CreateSession error = %v, want %v", err, ErrUserNotFound)
	}
}

func TestCreateSessionReturnsDatabaseError(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()
	user := createSessionTestUser(t, repository)
	tokenHash := []byte("duplicate-session-token")

	if _, err := repository.CreateSession(ctx, tokenHash, user.ID); err != nil {
		t.Fatalf("create initial session: %v", err)
	}

	_, err := repository.CreateSession(ctx, tokenHash, user.ID)
	if err == nil {
		t.Fatal("CreateSession returned no error for a duplicate token hash")
	}
	if errors.Is(err, ErrUserNotFound) {
		t.Fatalf("CreateSession error = %v, want a duplicate-token database error", err)
	}

	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Errorf("CreateSession error = %v, want a wrapped PostgreSQL unique-violation error", err)
	}
}

func TestFindSessionByTokenHash(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()
	user := createSessionTestUser(t, repository)
	tokenHash := []byte("find-session-token")

	created, err := repository.CreateSession(ctx, tokenHash, user.ID)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	found, err := repository.FindSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		t.Fatalf("FindSessionByTokenHash returned an unexpected error: %v", err)
	}
	if !bytes.Equal(found.TokenHash, created.TokenHash) ||
		found.UserID != created.UserID ||
		!found.CreatedAt.Equal(created.CreatedAt) ||
		!found.LastUsedAt.Equal(created.LastUsedAt) {
		t.Errorf("FindSessionByTokenHash returned %+v, want %+v", found, created)
	}
}

func TestFindUnknownSessionByTokenHash(t *testing.T) {
	repository := openTestRepository(t)

	_, err := repository.FindSessionByTokenHash(context.Background(), []byte("unknown-session-token"))
	if !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("FindSessionByTokenHash error = %v, want %v", err, ErrSessionNotFound)
	}
}

func TestFindSessionByTokenHashReturnsDatabaseError(t *testing.T) {
	repository := openTestRepository(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := repository.FindSessionByTokenHash(ctx, []byte("cancelled-session-query"))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("FindSessionByTokenHash error = %v, want an error wrapping %v", err, context.Canceled)
	}
	if errors.Is(err, ErrSessionNotFound) {
		t.Errorf("FindSessionByTokenHash error = %v, want a database error rather than ErrSessionNotFound", err)
	}
}

func TestTouchSession(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()
	user := createSessionTestUser(t, repository)
	tokenHash := []byte("touch-session-token")

	if _, err := repository.CreateSession(ctx, tokenHash, user.ID); err != nil {
		t.Fatalf("create session: %v", err)
	}
	before, err := repository.FindSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		t.Fatalf("find session before touch: %v", err)
	}

	time.Sleep(20 * time.Millisecond)
	if err := repository.TouchSession(ctx, tokenHash); err != nil {
		t.Fatalf("TouchSession returned an unexpected error: %v", err)
	}

	after, err := repository.FindSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		t.Fatalf("find session after touch: %v", err)
	}
	if after.LastUsedAt.Before(before.LastUsedAt) {
		t.Errorf("last-used-at moved backwards: before=%v after=%v", before.LastUsedAt, after.LastUsedAt)
	}
}

func TestTouchUnknownSession(t *testing.T) {
	repository := openTestRepository(t)

	err := repository.TouchSession(context.Background(), []byte("unknown-touch-token"))
	if !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("TouchSession error = %v, want %v", err, ErrSessionNotFound)
	}
}

func TestTouchSessionReturnsDatabaseError(t *testing.T) {
	repository := openTestRepository(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := repository.TouchSession(ctx, []byte("cancelled-touch"))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("TouchSession error = %v, want an error wrapping %v", err, context.Canceled)
	}
	if errors.Is(err, ErrSessionNotFound) {
		t.Errorf("TouchSession error = %v, want a database error rather than ErrSessionNotFound", err)
	}
}

func TestDeleteSession(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()
	user := createSessionTestUser(t, repository)
	tokenHash := []byte("delete-session-token")

	if _, err := repository.CreateSession(ctx, tokenHash, user.ID); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := repository.DeleteSession(ctx, tokenHash); err != nil {
		t.Fatalf("DeleteSession returned an unexpected error: %v", err)
	}

	_, err := repository.FindSessionByTokenHash(ctx, tokenHash)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("FindSessionByTokenHash error = %v, want %v", err, ErrSessionNotFound)
	}
}

func TestDeleteUnknownSession(t *testing.T) {
	repository := openTestRepository(t)

	if err := repository.DeleteSession(context.Background(), []byte("unknown-delete-token")); err != nil {
		t.Errorf("DeleteSession returned an unexpected error: %v", err)
	}
}

func TestDeleteSessionReturnsDatabaseError(t *testing.T) {
	repository := openTestRepository(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := repository.DeleteSession(ctx, []byte("cancelled-delete"))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("DeleteSession error = %v, want an error wrapping %v", err, context.Canceled)
	}
}

func TestDeletingUserDeletesSessions(t *testing.T) {
	repository := openTestRepository(t)
	ctx := context.Background()
	user := createSessionTestUser(t, repository)
	tokenHash := []byte("cascade-session-token")

	if _, err := repository.CreateSession(ctx, tokenHash, user.ID); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if _, err := repository.pool.Exec(ctx, "DELETE FROM users WHERE id = $1", user.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}

	_, err := repository.FindSessionByTokenHash(ctx, tokenHash)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("FindSessionByTokenHash error = %v, want %v", err, ErrSessionNotFound)
	}
}

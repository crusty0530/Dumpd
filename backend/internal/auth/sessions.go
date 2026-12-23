package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Session is a time constranted associated with a user
type Session struct {
	TokenHash  []byte
	UserID     pgtype.UUID
	CreatedAt  time.Time
	LastUsedAt time.Time
}

const foreignKeyviolation = "23503"

const createSessionQuery = `INSERT INTO sessions (token_hash, user_id)
							VALUES ($1, $2)
							RETURNING token_hash, user_id, created_at, last_used_at;`

// CreateSession inserts a new session and returns it with its generated created at and last used time
func (r *Repository) CreateSession(ctx context.Context, tokenHash []byte, userID pgtype.UUID) (Session, error) {
	var session Session
	err := r.pool.QueryRow(ctx, createSessionQuery, tokenHash, userID).Scan(&session.TokenHash, &session.UserID, &session.CreatedAt, &session.LastUsedAt)

	if err != nil {
		var pgErr *pgconn.PgError

		if errors.As(err, &pgErr) && pgErr.Code == foreignKeyviolation {
			return Session{}, ErrUserNotFound
		}

		return Session{}, fmt.Errorf("creating session: %w", err)
	}

	return session, nil
}

var ErrSessionNotFound = errors.New("session not found")

const findSessionByTokenHashQuery = `SELECT token_hash, user_id, created_at, last_used_at
									FROM sessions WHERE token_hash = $1;`

// Returns the session with the given token hash, or ErrSessionNotFound
func (r *Repository) FindSessionByTokenHash(ctx context.Context, tokenHash []byte) (Session, error) {
	var session Session
	err := r.pool.QueryRow(ctx, findSessionByTokenHashQuery, tokenHash).Scan(&session.TokenHash, &session.UserID, &session.CreatedAt, &session.LastUsedAt)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Session{}, ErrSessionNotFound
		}

		return Session{}, fmt.Errorf("finding session by token hash: %w", err)
	}
	return session, nil
}

const touchSessionQuery = `UPDATE sessions SET last_used_at = now() WHERE token_hash = $1;`

// Updates the session last_used_at to the current time
func (r *Repository) TouchSession(ctx context.Context, tokenHash []byte) error {
	tag, err := r.pool.Exec(ctx, touchSessionQuery, tokenHash)

	if err != nil {
		return fmt.Errorf("touching session: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return ErrSessionNotFound
	}

	return nil
}

const deleteSessionQuery = `DELETE FROM sessions WHERE token_hash = $1;`

// Deletes the session with the corrisponding token hash, deleting a session not found is not an error
func (r *Repository) DeleteSession(ctx context.Context, tokenHash []byte) error {
	_, err := r.pool.Exec(ctx, deleteSessionQuery, tokenHash)

	if err != nil {
		return fmt.Errorf("deleting session: %w", err)
	}

	return nil
}

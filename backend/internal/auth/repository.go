package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// User is a registered account.
type User struct {
	ID           pgtype.UUID
	Username     string
	Email        string
	PasswordHash string
	CreatedAt    time.Time
}

// Repository stores and loads users from Postgres.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository returns a Repository that uses the given pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

const createUserQuery = `INSERT INTO users (username, email, password_hash)
				VALUES ($1, $2, $3)
				RETURNING id, username, email, password_hash, created_at;`

// CreateUser inserts a new user and returns it with its generated ID and creation time.
func (r *Repository) CreateUser(ctx context.Context, username string, email string, passwordHash string) (User, error) {
	var user User
	err := r.pool.QueryRow(ctx, createUserQuery, username, email, passwordHash).Scan(&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.CreatedAt)

	if err != nil {
		return User{}, fmt.Errorf("creating user: %w", err)
	}

	return user, nil
}

package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

// Errors returned by functions when a specifc error occurs
var (
	ErrUsernameTaken = errors.New("username already taken")
	ErrEmailTaken    = errors.New("email already taken")
	ErrUserNotFound  = errors.New("user not found")
)

const (
	uniqueViolation    = "23505"
	usernameConstraint = "users_username_key"
	emailConstraint    = "users_email_key"
)

// CreateUser inserts a new user and returns it with its generated ID and creation time.
func (r *Repository) CreateUser(ctx context.Context, username string, email string, passwordHash string) (User, error) {
	var user User
	err := r.pool.QueryRow(ctx, createUserQuery, username, email, passwordHash).Scan(&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.CreatedAt)

	if err != nil {
		var pgErr *pgconn.PgError

		if errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
			switch pgErr.ConstraintName {
			case usernameConstraint:
				return User{}, ErrUsernameTaken
			case emailConstraint:
				return User{}, ErrEmailTaken
			}
		}

		return User{}, fmt.Errorf("creating user: %w", err)
	}

	return user, nil
}

const (
	findUserByUsernameQuery = `SELECT id, username, email, password_hash, created_at
						FROM users WHERE username = $1;`
	findUserByEmailQuery = `SELECT id, username, email, password_hash, created_at
						FROM users WHERE email = $1;`
	findUserByIDQuery = `SELECT id, username, email, password_hash, created_at
						FROM users WHERE id = $1;`
)

// Returns the user with the given username, or ErrUserNotFound.
func (r *Repository) FindUserByUsername(ctx context.Context, username string) (User, error) {
	var user User
	err := r.pool.QueryRow(ctx, findUserByUsernameQuery, username).Scan(&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.CreatedAt)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrUserNotFound
		}

		return User{}, fmt.Errorf("finding user by username: %w", err)
	}

	return user, nil
}

// Returns the user with the given username, or ErrUserNotFound.
func (r *Repository) FindUserByEmail(ctx context.Context, email string) (User, error) {
	var user User
	err := r.pool.QueryRow(ctx, findUserByEmailQuery, email).Scan(&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.CreatedAt)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrUserNotFound
		}

		return User{}, fmt.Errorf("finding user by email: %w", err)
	}

	return user, nil
}

func (r *Repository) FindUserByID(ctx context.Context, id pgtype.UUID) (User, error) {
	var user User
	err := r.pool.QueryRow(ctx, findUserByIDQuery, id).Scan(&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.CreatedAt)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrUserNotFound
		}

		return User{}, fmt.Errorf("finding user by id: %w", err)
	}

	return user, nil
}

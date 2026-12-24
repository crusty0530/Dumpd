package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/crypto/bcrypt"
)

type repositoryMethods interface {
	CreateUser(ctx context.Context, username string, email string, passwordHash string) (User, error)
	FindUserByUsername(ctx context.Context, username string) (User, error)
	FindUserByEmail(ctx context.Context, email string) (User, error)
	CreateSession(ctx context.Context, tokenHash []byte, userID pgtype.UUID) (Session, error)
	FindSessionByTokenHash(ctx context.Context, tokenHash []byte) (Session, error)
	TouchSession(ctx context.Context, tokenHash []byte) error
	DeleteSession(ctx context.Context, tokenHash []byte) error
}

type Service struct {
	repository      repositoryMethods
	now             func() time.Time
	idleTimeout     time.Duration
	absoluteTimeout time.Duration
	bcryptCost      int
}

func NewService(repository repositoryMethods, now func() time.Time, idleTimeout time.Duration, absoluteTimeout time.Duration, bcryptCost int) *Service {
	return &Service{
		repository:      repository,
		now:             now,
		idleTimeout:     idleTimeout,
		absoluteTimeout: absoluteTimeout,
		bcryptCost:      bcryptCost,
	}
}

var (
	ErrUsernameTooShort       = errors.New("username must be between 3 or more characters long")
	ErrUsernameTooLong        = errors.New("username must be 32 or less characters")
	ErrUsernameContainsSpaces = errors.New("username must not contain spaces")
	ErrUsernameContainsAt     = errors.New("username must not contain @ symbol")
	ErrEmailEmpty             = errors.New("email must not be empty")
	ErrEmailNotValid          = errors.New("email is not a valid address")
	ErrPasswordTooShort       = errors.New("password must be 8 or more characters long")
	ErrPasswordTooLong        = errors.New("password must be 72 or less bytes")
)

func validateUsername(username string) error {
	usernameLength := utf8.RuneCountInString(username)

	if usernameLength > 32 {
		return ErrUsernameTooLong
	}
	if usernameLength < 3 {
		return ErrUsernameTooShort
	}
	if strings.Contains(username, " ") {
		return ErrUsernameContainsSpaces
	}
	if strings.Contains(username, "@") {
		return ErrUsernameContainsAt
	}
	return nil
}

func validateEmail(email string) error {
	if email == "" {
		return ErrEmailEmpty
	}
	if !strings.Contains(email, "@") {
		return ErrEmailNotValid
	}
	return nil
}

func validatePassword(password string) error {
	if len(password) > 72 {
		return ErrPasswordTooLong
	}
	if utf8.RuneCountInString(password) < 8 {
		return ErrPasswordTooShort
	}
	return nil
}

func (s *Service) Register(ctx context.Context, username string, email string, password string) (User, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	email = strings.ToLower(strings.TrimSpace(email))

	if err := validateUsername(username); err != nil {
		return User{}, err
	}
	if err := validateEmail(email); err != nil {
		return User{}, err
	}
	if err := validatePassword(password); err != nil {
		return User{}, err
	}

	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), s.bcryptCost)

	if err != nil {
		return User{}, fmt.Errorf("hashing password: %w", err)
	}

	return s.repository.CreateUser(ctx, username, email, string(passwordHash))
}

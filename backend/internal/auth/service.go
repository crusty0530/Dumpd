package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/crypto/bcrypt"
)

// repository methods
type authRepository interface {
	CreateUser(ctx context.Context, username string, email string, passwordHash string) (User, error)
	FindUserByUsername(ctx context.Context, username string) (User, error)
	FindUserByEmail(ctx context.Context, email string) (User, error)
	FindUserByID(ctx context.Context, id pgtype.UUID) (User, error)
	CreateSession(ctx context.Context, tokenHash []byte, userID pgtype.UUID) (Session, error)
	FindSessionByTokenHash(ctx context.Context, tokenHash []byte) (Session, error)
	TouchSession(ctx context.Context, tokenHash []byte) error
	DeleteSession(ctx context.Context, tokenHash []byte) error
}

type Service struct {
	repository      authRepository
	now             func() time.Time
	idleTimeout     time.Duration
	absoluteTimeout time.Duration
	bcryptCost      int
	dummyHash       []byte
}

// creates a new service with the fields
func NewService(repository authRepository, now func() time.Time, idleTimeout time.Duration, absoluteTimeout time.Duration, bcryptCost int) (*Service, error) {
	dummyHash, err := bcrypt.GenerateFromPassword([]byte("dummy-hash-dummy!"), bcryptCost)
	if err != nil {
		return nil, fmt.Errorf("creating dummy hash: %w", err)
	}

	return &Service{
		repository:      repository,
		now:             now,
		idleTimeout:     idleTimeout,
		absoluteTimeout: absoluteTimeout,
		bcryptCost:      bcryptCost,
		dummyHash:       dummyHash,
	}, nil
}

// specific errors
var (
	ErrUsernameTooShort       = errors.New("username must be at least 3 characters long")
	ErrUsernameTooLong        = errors.New("username must be 32 or less characters")
	ErrUsernameContainsSpaces = errors.New("username must not contain spaces")
	ErrUsernameContainsAt     = errors.New("username must not contain @ symbol")
	ErrEmailEmpty             = errors.New("email must not be empty")
	ErrEmailNotValid          = errors.New("email is not a valid address")
	ErrPasswordTooShort       = errors.New("password must be at least 8 characters long")
	ErrPasswordTooLong        = errors.New("password must be 72 or less bytes")
	ErrInvalidCredentials     = errors.New("invalid username, email, or password")
	ErrSessionExpired         = errors.New("session has expired")
)

// helper function to validate the username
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

// helper function to validate the email
func validateEmail(email string) error {
	if email == "" {
		return ErrEmailEmpty
	}
	if !strings.Contains(email, "@") {
		return ErrEmailNotValid
	}
	return nil
}

// helper function to validate teh password
func validatePassword(password string) error {
	if len(password) > 72 {
		return ErrPasswordTooLong
	}
	if utf8.RuneCountInString(password) < 8 {
		return ErrPasswordTooShort
	}
	return nil
}

// registers a user with the following username, email, password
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

const tokenLength = 32

// helper function to generate a opaque session token
func generateToken() (string, error) {
	b := make([]byte, tokenLength)

	_, err := rand.Read(b)
	if err != nil {
		return "", fmt.Errorf("generating token: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(b), nil
}

// helper function to hash the opaque session token
func hashToken(token string) []byte {
	hashedToken := sha256.Sum256([]byte(token))
	return hashedToken[:]
}

// logs in a user with the if the username or email as an identifier matches a user and the password matches as well and returns the token
func (s *Service) Login(ctx context.Context, identifier string, password string) (string, error) {
	identifier = strings.ToLower(strings.TrimSpace(identifier))
	var user User
	var err error

	if strings.Contains(identifier, "@") {
		user, err = s.repository.FindUserByEmail(ctx, identifier)
	} else {
		user, err = s.repository.FindUserByUsername(ctx, identifier)
	}

	if errors.Is(err, ErrUserNotFound) {
		// this line exist to keep timing equal if a user does not exist
		_ = bcrypt.CompareHashAndPassword(s.dummyHash, []byte(password))
		return "", ErrInvalidCredentials
	}

	if err != nil {
		return "", fmt.Errorf("finding user: %w", err)
	}

	err = bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password))
	if err != nil {
		return "", ErrInvalidCredentials
	}

	token, err := generateToken()
	if err != nil {
		return "", err
	}

	hash := hashToken(token)
	_, err = s.repository.CreateSession(ctx, hash, user.ID)
	if err != nil {
		return "", fmt.Errorf("creating session: %w", err)
	}

	return token, nil
}

// helper function to check if the session is expired
func (s *Service) isExpired(session Session, now time.Time) bool {
	return s.absoluteTimeout <= now.Sub(session.CreatedAt) || s.idleTimeout <= now.Sub(session.LastUsedAt)
}

// athenticates a user by checking if a session exists and if so, that the session is still valid
func (s *Service) Authenticate(ctx context.Context, token string) (Session, error) {
	hashedToken := hashToken(token)
	session, err := s.repository.FindSessionByTokenHash(ctx, hashedToken)

	if errors.Is(err, ErrSessionNotFound) {
		return Session{}, ErrSessionNotFound
	}

	if err != nil {
		return Session{}, fmt.Errorf("authenticating session: %w", err)
	}

	now := s.now()
	if s.isExpired(session, now) {
		// cleanup failure doesn't change the outcome
		_ = s.repository.DeleteSession(ctx, hashedToken)
		return Session{}, ErrSessionExpired
	}

	err = s.repository.TouchSession(ctx, hashedToken)
	if err != nil {
		return Session{}, fmt.Errorf("touching session: %w", err)
	}

	session.LastUsedAt = now

	return session, nil
}

// logs out the active user and deletes the session
func (s *Service) Logout(ctx context.Context, token string) error {
	hashedToken := hashToken(token)

	err := s.repository.DeleteSession(ctx, hashedToken)
	if err != nil {
		return fmt.Errorf("deleting session: %w", err)
	}

	return nil
}

func (s *Service) CurrentUser(ctx context.Context, userID pgtype.UUID) (User, error) {
	return s.repository.FindUserByID(ctx, userID)
}

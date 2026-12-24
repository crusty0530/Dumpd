package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/crypto/bcrypt"
)

type fakeRepository struct {
	createUserCalls int
	username        string
	email           string
	passwordHash    string
	createUserErr   error
	users           map[string]User
	usernameFindErr error
	emailFindErr    error
	createSessionCalled bool
	sessionTokenHash    []byte
	sessionUserID       pgtype.UUID
	createSessionErr    error
}

func (f *fakeRepository) CreateUser(_ context.Context, username string, email string, passwordHash string) (User, error) {
	f.createUserCalls++
	f.username = username
	f.email = email
	f.passwordHash = passwordHash
	if f.createUserErr != nil {
		return User{}, f.createUserErr
	}
	user := User{
		ID:           pgtype.UUID{Bytes: [16]byte{1}, Valid: true},
		Username:     username,
		Email:        email,
		PasswordHash: passwordHash,
	}
	if f.users == nil {
		f.users = make(map[string]User)
	}
	f.users[username] = user
	f.users[email] = user
	return user, nil
}

func (f *fakeRepository) FindUserByUsername(_ context.Context, username string) (User, error) {
	if f.usernameFindErr != nil {
		return User{}, f.usernameFindErr
	}
	user, ok := f.users[username]
	if !ok {
		return User{}, ErrUserNotFound
	}
	return user, nil
}

func (f *fakeRepository) FindUserByEmail(_ context.Context, email string) (User, error) {
	if f.emailFindErr != nil {
		return User{}, f.emailFindErr
	}
	user, ok := f.users[email]
	if !ok {
		return User{}, ErrUserNotFound
	}
	return user, nil
}

func (f *fakeRepository) CreateSession(_ context.Context, tokenHash []byte, userID pgtype.UUID) (Session, error) {
	f.createSessionCalled = true
	f.sessionTokenHash = append([]byte(nil), tokenHash...)
	f.sessionUserID = userID
	if f.createSessionErr != nil {
		return Session{}, f.createSessionErr
	}
	return Session{TokenHash: tokenHash, UserID: userID}, nil
}

func (*fakeRepository) FindSessionByTokenHash(context.Context, []byte) (Session, error) {
	return Session{}, nil
}

func (*fakeRepository) TouchSession(context.Context, []byte) error {
	return nil
}

func (*fakeRepository) DeleteSession(context.Context, []byte) error {
	return nil
}

func newTestService(t *testing.T, repository authRepository) *Service {
	t.Helper()
	fixedTime := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	service, err := NewService(repository, func() time.Time { return fixedTime }, time.Minute, time.Hour, bcrypt.MinCost)
	if err != nil {
		t.Fatalf("NewService returned an unexpected error: %v", err)
	}
	return service
}

func newLoginFixture(t *testing.T) (*Service, *fakeRepository, string, pgtype.UUID) {
	t.Helper()
	const password = "CorrectPassword1"
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword returned an unexpected error: %v", err)
	}
	userID := pgtype.UUID{Bytes: [16]byte{1, 2, 3}, Valid: true}
	user := User{
		ID:           userID,
		Username:     "chrisw",
		Email:        "chris@rit.edu",
		PasswordHash: string(passwordHash),
	}
	repository := &fakeRepository{
		users: map[string]User{
			user.Username: user,
			user.Email:    user,
		},
	}
	return newTestService(t, repository), repository, password, userID
}

func TestNewService(t *testing.T) {
	t.Run("valid bcrypt cost", func(t *testing.T) {
		service, err := NewService(&fakeRepository{}, time.Now, time.Minute, time.Hour, bcrypt.MinCost)
		if err != nil {
			t.Fatalf("NewService returned an unexpected error: %v", err)
		}
		if service == nil {
			t.Fatal("NewService returned a nil service")
		}
	})

	t.Run("invalid bcrypt cost", func(t *testing.T) {
		service, err := NewService(&fakeRepository{}, time.Now, time.Minute, time.Hour, bcrypt.MaxCost+1)
		if err == nil {
			t.Fatal("NewService returned no error for an invalid bcrypt cost")
		}
		if service != nil {
			t.Fatalf("NewService returned a non-nil service on error: %#v", service)
		}
	})
}

func TestGenerateToken(t *testing.T) {
	token, err := generateToken()
	if err != nil {
		t.Fatalf("generateToken returned an unexpected error: %v", err)
	}
	if token == "" {
		t.Fatal("generateToken returned an empty token")
	}

	secondToken, err := generateToken()
	if err != nil {
		t.Fatalf("second generateToken returned an unexpected error: %v", err)
	}
	if token == secondToken {
		t.Fatal("generateToken returned the same token twice")
	}

	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("token is not valid RawURLEncoding: %v", err)
	}
	if len(decoded) != 32 {
		t.Errorf("decoded token length = %d, want 32", len(decoded))
	}
}

func TestHashToken(t *testing.T) {
	token := "opaque-session-token"
	hash := hashToken(token)
	if !bytes.Equal(hash, hashToken(token)) {
		t.Fatal("hashToken returned different hashes for the same token")
	}
	if bytes.Equal(hash, hashToken("another-session-token")) {
		t.Fatal("hashToken returned the same hash for different tokens")
	}
	if len(hash) != 32 {
		t.Errorf("hashToken length = %d, want 32", len(hash))
	}
}

func TestValidateUsername(t *testing.T) {
	tests := []struct {
		name     string
		username string
		wantErr  error
	}{
		{name: "two characters", username: "ab", wantErr: ErrUsernameTooShort},
		{name: "three characters", username: "abc"},
		{name: "32 characters", username: strings.Repeat("a", 32)},
		{name: "33 characters", username: strings.Repeat("a", 33), wantErr: ErrUsernameTooLong},
		{name: "contains a space", username: "ab c", wantErr: ErrUsernameContainsSpaces},
		{name: "contains at sign", username: "ab@c", wantErr: ErrUsernameContainsAt},
		{name: "multibyte characters", username: strings.Repeat("é", 3)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateUsername(test.username); !errors.Is(err, test.wantErr) {
				t.Errorf("validateUsername(%q) error = %v, want %v", test.username, err, test.wantErr)
			}
		})
	}
}

func TestValidateEmail(t *testing.T) {
	tests := []struct {
		name    string
		email   string
		wantErr error
	}{
		{name: "empty", email: "", wantErr: ErrEmailEmpty},
		{name: "missing at sign", email: "invalid.example.com", wantErr: ErrEmailNotValid},
		{name: "valid", email: "valid@example.com"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateEmail(test.email); !errors.Is(err, test.wantErr) {
				t.Errorf("validateEmail(%q) error = %v, want %v", test.email, err, test.wantErr)
			}
		})
	}
}

func TestValidatePassword(t *testing.T) {
	tests := []struct {
		name     string
		password string
		wantErr  error
	}{
		{name: "seven characters", password: "1234567", wantErr: ErrPasswordTooShort},
		{name: "eight characters", password: "12345678"},
		{name: "72 bytes", password: strings.Repeat("a", 72)},
		{name: "73 bytes", password: strings.Repeat("a", 73), wantErr: ErrPasswordTooLong},
		{name: "multibyte password exceeds byte limit", password: strings.Repeat("é", 37), wantErr: ErrPasswordTooLong},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validatePassword(test.password); !errors.Is(err, test.wantErr) {
				t.Errorf("validatePassword(%q) error = %v, want %v", test.password, err, test.wantErr)
			}
		})
	}
}

func TestRegister(t *testing.T) {
	t.Run("creates user with a verifiable password hash", func(t *testing.T) {
		repository := &fakeRepository{}
		service := newTestService(t, repository)
		password := "Password1"

		_, err := service.Register(context.Background(), "ChrisW", "Chris@RIT.edu", password)
		if err != nil {
			t.Fatalf("Register returned an unexpected error: %v", err)
		}
		if repository.createUserCalls != 1 {
			t.Fatalf("CreateUser calls = %d, want 1", repository.createUserCalls)
		}
		if repository.passwordHash == password {
			t.Fatal("stored password hash is the plain password")
		}
		if err := bcrypt.CompareHashAndPassword([]byte(repository.passwordHash), []byte(password)); err != nil {
			t.Errorf("stored password hash does not match the password: %v", err)
		}
	})

	t.Run("normalizes username and email but preserves password", func(t *testing.T) {
		repository := &fakeRepository{}
		service := newTestService(t, repository)
		password := " Pass word1 "

		_, err := service.Register(context.Background(), " ChrisW ", " Chris@RIT.edu ", password)
		if err != nil {
			t.Fatalf("Register returned an unexpected error: %v", err)
		}
		if repository.username != "chrisw" {
			t.Errorf("username passed to CreateUser = %q, want %q", repository.username, "chrisw")
		}
		if repository.email != "chris@rit.edu" {
			t.Errorf("email passed to CreateUser = %q, want %q", repository.email, "chris@rit.edu")
		}
		if err := bcrypt.CompareHashAndPassword([]byte(repository.passwordHash), []byte(password)); err != nil {
			t.Errorf("stored hash does not match the unmodified password: %v", err)
		}
	})

	t.Run("does not call repository for validation failures", func(t *testing.T) {
		tests := []struct {
			name     string
			username string
			email    string
			password string
			wantErr  error
		}{
			{name: "username too short", username: "ab", email: "valid@example.com", password: "Password1", wantErr: ErrUsernameTooShort},
			{name: "username too long", username: strings.Repeat("a", 33), email: "valid@example.com", password: "Password1", wantErr: ErrUsernameTooLong},
			{name: "username contains space", username: "ab c", email: "valid@example.com", password: "Password1", wantErr: ErrUsernameContainsSpaces},
			{name: "username contains at sign", username: "ab@c", email: "valid@example.com", password: "Password1", wantErr: ErrUsernameContainsAt},
			{name: "email empty", username: "validuser", email: "", password: "Password1", wantErr: ErrEmailEmpty},
			{name: "email invalid", username: "validuser", email: "invalid.example.com", password: "Password1", wantErr: ErrEmailNotValid},
			{name: "password too short", username: "validuser", email: "valid@example.com", password: "1234567", wantErr: ErrPasswordTooShort},
			{name: "password too long", username: "validuser", email: "valid@example.com", password: strings.Repeat("a", 73), wantErr: ErrPasswordTooLong},
		}

		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				repository := &fakeRepository{}
				service := newTestService(t, repository)

				_, err := service.Register(context.Background(), test.username, test.email, test.password)
				if !errors.Is(err, test.wantErr) {
					t.Errorf("Register error = %v, want %v", err, test.wantErr)
				}
				if repository.createUserCalls != 0 {
					t.Errorf("CreateUser calls = %d, want 0", repository.createUserCalls)
				}
			})
		}
	})

	t.Run("preserves username taken error", func(t *testing.T) {
		repository := &fakeRepository{createUserErr: ErrUsernameTaken}
		service := newTestService(t, repository)

		_, err := service.Register(context.Background(), "validuser", "valid@example.com", "Password1")
		if !errors.Is(err, ErrUsernameTaken) {
			t.Errorf("Register error = %v, want %v", err, ErrUsernameTaken)
		}
	})

	t.Run("preserves email taken error", func(t *testing.T) {
		repository := &fakeRepository{createUserErr: ErrEmailTaken}
		service := newTestService(t, repository)

		_, err := service.Register(context.Background(), "validuser", "valid@example.com", "Password1")
		if !errors.Is(err, ErrEmailTaken) {
			t.Errorf("Register error = %v, want %v", err, ErrEmailTaken)
		}
	})
}

func TestLoginSuccess(t *testing.T) {
	tests := []struct {
		name       string
		identifier string
	}{
		{name: "username", identifier: "chrisw"},
		{name: "email", identifier: "chris@rit.edu"},
		{name: "normalizes username", identifier: " ChrisW "},
		{name: "normalizes email", identifier: "CHRIS@RIT.EDU"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service, repository, password, userID := newLoginFixture(t)
			token, err := service.Login(context.Background(), test.identifier, password)
			if err != nil {
				t.Fatalf("Login returned an unexpected error: %v", err)
			}
			if token == "" {
				t.Fatal("Login returned an empty token")
			}
			if !repository.createSessionCalled {
				t.Fatal("Login did not call CreateSession")
			}
			if !bytes.Equal(repository.sessionTokenHash, hashToken(token)) {
				t.Errorf("CreateSession token hash = %x, want %x", repository.sessionTokenHash, hashToken(token))
			}
			if repository.sessionUserID != userID {
				t.Errorf("CreateSession user ID = %v, want %v", repository.sessionUserID, userID)
			}
		})
	}

	t.Run("returns a different token for each login", func(t *testing.T) {
		service, _, password, _ := newLoginFixture(t)
		firstToken, err := service.Login(context.Background(), "chrisw", password)
		if err != nil {
			t.Fatalf("first Login returned an unexpected error: %v", err)
		}
		secondToken, err := service.Login(context.Background(), "chrisw", password)
		if err != nil {
			t.Fatalf("second Login returned an unexpected error: %v", err)
		}
		if firstToken == secondToken {
			t.Fatal("successful logins returned the same token")
		}
	})
}

func TestLoginInvalidCredentials(t *testing.T) {
	tests := []struct {
		name       string
		identifier string
		password   string
	}{
		{name: "wrong password", identifier: "chrisw", password: "WrongPassword1"},
		{name: "unknown username", identifier: "unknownuser", password: "CorrectPassword1"},
		{name: "unknown email", identifier: "unknown@example.com", password: "CorrectPassword1"},
		{name: "dummy password does not authenticate a real user", identifier: "chrisw", password: "dummy-hash-dummy!"},
		{name: "password is case-sensitive", identifier: "chrisw", password: "correctpassword1"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service, repository, _, _ := newLoginFixture(t)
			_, err := service.Login(context.Background(), test.identifier, test.password)
			if !errors.Is(err, ErrInvalidCredentials) {
				t.Errorf("Login error = %v, want %v", err, ErrInvalidCredentials)
			}
			if repository.createSessionCalled {
				t.Error("Login called CreateSession for invalid credentials")
			}
		})
	}
}

func TestLoginRepositoryError(t *testing.T) {
	service, repository, password, _ := newLoginFixture(t)
	repository.usernameFindErr = errors.New("db down")

	_, err := service.Login(context.Background(), "chrisw", password)
	if err == nil {
		t.Fatal("Login returned no error for a repository failure")
	}
	if errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Login error = %v, want a repository error rather than ErrInvalidCredentials", err)
	}
	if repository.createSessionCalled {
		t.Error("Login called CreateSession after a repository failure")
	}
}

func TestLoginCreateSessionError(t *testing.T) {
	service, repository, password, _ := newLoginFixture(t)
	repository.createSessionErr = errors.New("db down")

	token, err := service.Login(context.Background(), "chrisw", password)
	if err == nil {
		t.Fatal("Login returned no error when CreateSession failed")
	}
	if token != "" {
		t.Errorf("Login token = %q, want empty", token)
	}
	if !repository.createSessionCalled {
		t.Error("Login did not call CreateSession")
	}
}

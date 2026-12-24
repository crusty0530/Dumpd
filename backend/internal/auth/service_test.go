package auth

import (
	"context"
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
		Username:     username,
		Email:        email,
		PasswordHash: passwordHash,
	}
	if f.users == nil {
		f.users = make(map[string]User)
	}
	f.users[username] = user
	return user, nil
}

func (*fakeRepository) FindUserByUsername(context.Context, string) (User, error) {
	return User{}, nil
}

func (*fakeRepository) FindUserByEmail(context.Context, string) (User, error) {
	return User{}, nil
}

func (*fakeRepository) CreateSession(context.Context, []byte, pgtype.UUID) (Session, error) {
	return Session{}, nil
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

func newTestService(repository repositoryMethods) *Service {
	fixedTime := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	return NewService(repository, func() time.Time { return fixedTime }, time.Minute, time.Hour, bcrypt.MinCost)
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
		service := newTestService(repository)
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
		service := newTestService(repository)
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
				service := newTestService(repository)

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
		service := newTestService(repository)

		_, err := service.Register(context.Background(), "validuser", "valid@example.com", "Password1")
		if !errors.Is(err, ErrUsernameTaken) {
			t.Errorf("Register error = %v, want %v", err, ErrUsernameTaken)
		}
	})

	t.Run("preserves email taken error", func(t *testing.T) {
		repository := &fakeRepository{createUserErr: ErrEmailTaken}
		service := newTestService(repository)

		_, err := service.Register(context.Background(), "validuser", "valid@example.com", "Password1")
		if !errors.Is(err, ErrEmailTaken) {
			t.Errorf("Register error = %v, want %v", err, ErrEmailTaken)
		}
	})
}
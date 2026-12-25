package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

type fakeAuthService struct {
	user User
	err  error
}

func (f *fakeAuthService) Register(_ context.Context, _, _, _ string) (User, error) {
	return f.user, f.err
}

func (f *fakeAuthService) Login(context.Context, string, string) (string, error) {
	return "", nil
}

func (f *fakeAuthService) Authenticate(context.Context, string) (Session, error) {
	return Session{}, nil
}

func (f *fakeAuthService) Logout(context.Context, string) error {
	return nil
}

func newRegisterRequest(body string) *http.Request {
	return httptest.NewRequest(http.MethodPost, "/auth/register", bytes.NewBufferString(body))
}

func registerThroughMux(t *testing.T, service authService, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	NewHandler(service, false, time.Hour).Routes(mux)

	req := newRegisterRequest(body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestRegisterValidBody(t *testing.T) {
	createdAt := time.Date(2026, time.December, 25, 18, 0, 0, 0, time.UTC)
	service := &fakeAuthService{user: User{
		ID:           pgtype.UUID{Bytes: [16]byte{1, 2, 3}, Valid: true},
		Username:     "testuser",
		Email:        "test@example.com",
		PasswordHash: "secret-password-hash",
		CreatedAt:    createdAt,
	}}

	rec := registerThroughMux(t, service, `{"username":"testuser","email":"test@example.com","password":"Password1"}`)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body = %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	for _, key := range []string{"id", "username", "email", "created_at"} {
		if _, ok := body[key]; !ok {
			t.Errorf("response is missing %q key: %s", key, rec.Body.String())
		}
	}
	if _, ok := body["password_hash"]; ok {
		t.Errorf("response contains password_hash: %s", rec.Body.String())
	}
	if _, ok := body["PasswordHash"]; ok {
		t.Errorf("response contains password hash field: %s", rec.Body.String())
	}
}

func TestRegisterMalformedJSON(t *testing.T) {
	rec := registerThroughMux(t, &fakeAuthService{}, `{"username":`)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	assertErrorResponse(t, rec, "invalid request body")
}

func TestRegisterBodyOver4KB(t *testing.T) {
	body := `{"username":"testuser","email":"test@example.com","password":"` +
		strings.Repeat("a", 4096) + `"}`
	rec := registerThroughMux(t, &fakeAuthService{}, body)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	assertErrorResponse(t, rec, "invalid request body")
}

func TestRegisterValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{name: "username too short", err: ErrUsernameTooShort},
		{name: "username too long", err: ErrUsernameTooLong},
		{name: "username contains spaces", err: ErrUsernameContainsSpaces},
		{name: "username contains at sign", err: ErrUsernameContainsAt},
		{name: "email empty", err: ErrEmailEmpty},
		{name: "email invalid", err: ErrEmailNotValid},
		{name: "password too short", err: ErrPasswordTooShort},
		{name: "password too long", err: ErrPasswordTooLong},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rec := registerThroughMux(t, &fakeAuthService{err: test.err},
				`{"username":"testuser","email":"test@example.com","password":"Password1"}`)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
			}
			assertErrorResponse(t, rec, test.err.Error())
		})
	}
}

func TestRegisterTakenErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{name: "username taken", err: ErrUsernameTaken},
		{name: "email taken", err: ErrEmailTaken},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rec := registerThroughMux(t, &fakeAuthService{err: test.err},
				`{"username":"testuser","email":"test@example.com","password":"Password1"}`)

			if rec.Code != http.StatusConflict {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusConflict)
			}
		})
	}
}

func TestRegisterInternalErrorDoesNotLeak(t *testing.T) {
	realErr := errors.New("database password: super-secret")
	rec := registerThroughMux(t, &fakeAuthService{err: realErr},
		`{"username":"testuser","email":"test@example.com","password":"Password1"}`)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if strings.Contains(rec.Body.String(), realErr.Error()) {
		t.Errorf("response leaks internal error: %s", rec.Body.String())
	}
	assertErrorResponse(t, rec, "internal server error")
}

func assertErrorResponse(t *testing.T, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}

	var body errorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding error response: %v", err)
	}
	if body.Error != want {
		t.Errorf("error = %q, want %q", body.Error, want)
	}
}
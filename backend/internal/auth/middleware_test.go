package auth

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestRequireAuthValidCookie(t *testing.T) {
	const token = "cookie-session-token"
	session := Session{
		TokenHash: []byte("token-hash"),
		UserID:    pgtype.UUID{Bytes: [16]byte{1}, Valid: true},
	}
	service := &fakeAuthService{authenticateSession: session}
	nextCalled := false
	var gotSession Session
	var gotSessionOK bool

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		gotSession, gotSessionOK = SessionFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("authorized"))
	})
	handler := NewHandler(service, false, 0).RequireAuth(next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !nextCalled {
		t.Fatal("next handler was not called")
	}
	if !gotSessionOK || gotSession.UserID != session.UserID || !bytes.Equal(gotSession.TokenHash, session.TokenHash) {
		t.Errorf("SessionFromContext = (%+v, %t), want (%+v, true)", gotSession, gotSessionOK, session)
	}
	if !service.authenticateCalled || service.authenticateToken != token {
		t.Errorf("Authenticate called = %t with token %q, want true with %q",
			service.authenticateCalled, service.authenticateToken, token)
	}
	if rec.Code != http.StatusOK || rec.Body.String() != "authorized" {
		t.Errorf("response = (%d, %q), want (%d, %q)",
			rec.Code, rec.Body.String(), http.StatusOK, "authorized")
	}
}

func TestRequireAuthRejectsMissingOrMismatchedCookie(t *testing.T) {
	tests := []struct {
		name   string
		cookie *http.Cookie
	}{
		{name: "no cookie"},
		{name: "different cookie name", cookie: &http.Cookie{Name: "other_session", Value: "token"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &fakeAuthService{}
			nextCalled := false
			handler := NewHandler(service, false, 0).RequireAuth(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			}))
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if test.cookie != nil {
				req.AddCookie(test.cookie)
			}
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if nextCalled {
				t.Error("next handler was called")
			}
			if service.authenticateCalled {
				t.Error("Authenticate was called without the expected cookie")
			}
		})
	}
}

func TestRequireAuthClearsInvalidSessionCookie(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{name: "not found", err: ErrSessionNotFound},
		{name: "expired", err: ErrSessionExpired},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &fakeAuthService{authenticateErr: test.err}
			nextCalled := false
			handler := NewHandler(service, false, 0).RequireAuth(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			}))
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "invalid-token"})
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if nextCalled {
				t.Error("next handler was called")
			}
			cleared := findCookie(t, rec, sessionCookieName)
			if cleared.MaxAge > 0 {
				t.Errorf("cleared cookie MaxAge = %d, want <= 0", cleared.MaxAge)
			}
			if cleared.Path != "/" {
				t.Errorf("cleared cookie Path = %q, want /", cleared.Path)
			}
			assertErrorResponse(t, rec, "session expired")
		})
	}
}

func TestRequireAuthInternalErrorDoesNotClearCookie(t *testing.T) {
	service := &fakeAuthService{authenticateErr: errors.New("database unavailable")}
	nextCalled := false
	handler := NewHandler(service, false, 0).RequireAuth(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if nextCalled {
		t.Error("next handler was called")
	}
	assertErrorResponse(t, rec, "internal server error")
	assertNoCookie(t, rec, sessionCookieName)
}

func TestSessionFromContextWithoutSession(t *testing.T) {
	if _, ok := SessionFromContext(context.Background()); ok {
		t.Error("SessionFromContext returned ok for context.Background()")
	}

	ctx := context.WithValue(context.Background(), "session", Session{
		UserID: pgtype.UUID{Bytes: [16]byte{1}, Valid: true},
	})
	if _, ok := SessionFromContext(ctx); ok {
		t.Error("SessionFromContext returned ok for a value stored under a different key")
	}
}

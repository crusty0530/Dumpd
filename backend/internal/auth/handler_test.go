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
	registerUser     User
	registerErr      error
	registerCalled   bool
	registerUsername string
	registerEmail    string
	registerPassword string

	loginToken      string
	loginErr        error
	loginCalled     bool
	loginIdentifier string
	loginPassword   string

	authenticateSession Session
	authenticateErr     error
	authenticateCalled bool
	authenticateToken  string

	currentUser         User
	currentUserErr      error
	currentUserCalled   bool
	currentUserID       pgtype.UUID

	logoutErr    error
	logoutCalled bool
	logoutToken  string
}

func (f *fakeAuthService) Register(_ context.Context, username, email, password string) (User, error) {
	f.registerCalled = true
	f.registerUsername = username
	f.registerEmail = email
	f.registerPassword = password
	return f.registerUser, f.registerErr
}

func (f *fakeAuthService) Login(_ context.Context, identifier, password string) (string, error) {
	f.loginCalled = true
	f.loginIdentifier = identifier
	f.loginPassword = password
	return f.loginToken, f.loginErr
}

func (f *fakeAuthService) Authenticate(_ context.Context, token string) (Session, error) {
	f.authenticateCalled = true
	f.authenticateToken = token
	return f.authenticateSession, f.authenticateErr
}

func (f *fakeAuthService) CurrentUser(_ context.Context, userID pgtype.UUID) (User, error) {
	f.currentUserCalled = true
	f.currentUserID = userID
	return f.currentUser, f.currentUserErr
}

func (f *fakeAuthService) Logout(_ context.Context, token string) error {
	f.logoutCalled = true
	f.logoutToken = token
	return f.logoutErr
}

func requestThroughMux(
	t *testing.T,
	service authService,
	secureCookies bool,
	cookieLifetime time.Duration,
	method, path, body string,
	cookie *http.Cookie,
) *httptest.ResponseRecorder {
	t.Helper()

	mux := http.NewServeMux()
	NewHandler(service, secureCookies, cookieLifetime).Routes(mux)

	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

const validRegisterBody = `{"username":"testuser","email":"test@example.com","password":"Password1"}`

const validLoginBody = `{"identifier":"testuser","password":"Password1"}`

func TestRegisterValidBody(t *testing.T) {
	createdAt := time.Date(2026, time.December, 25, 18, 0, 0, 0, time.UTC)
	service := &fakeAuthService{registerUser: User{
		ID:           pgtype.UUID{Bytes: [16]byte{1, 2, 3}, Valid: true},
		Username:     "testuser",
		Email:        "test@example.com",
		PasswordHash: "secret-password-hash",
		CreatedAt:    createdAt,
	}}

	rec := requestThroughMux(t, service, false, time.Hour,
		http.MethodPost, "/auth/register", validRegisterBody, nil)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body = %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if !service.registerCalled {
		t.Fatal("Register was not called")
	}
	if service.registerUsername != "testuser" ||
		service.registerEmail != "test@example.com" ||
		service.registerPassword != "Password1" {
		t.Errorf("Register arguments = (%q, %q, %q), want (%q, %q, %q)",
			service.registerUsername, service.registerEmail, service.registerPassword,
			"testuser", "test@example.com", "Password1")
	}
	if service.loginCalled || service.authenticateCalled || service.logoutCalled {
		t.Error("unexpected auth service method was called")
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
	service := &fakeAuthService{}
	rec := requestThroughMux(t, service, false, time.Hour,
		http.MethodPost, "/auth/register", `{"username":`, nil)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	assertErrorResponse(t, rec, "invalid request body")
	if service.registerCalled {
		t.Error("Register was called for malformed JSON")
	}
}

func TestRegisterTrailingJSON(t *testing.T) {
	rec := requestThroughMux(t, &fakeAuthService{}, false, time.Hour,
		http.MethodPost, "/auth/register", validRegisterBody+` {}`, nil)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	assertErrorResponse(t, rec, "invalid request body")
}

func TestRegisterBodyOver4KB(t *testing.T) {
	body := `{"username":"testuser","email":"test@example.com","password":"` +
		strings.Repeat("a", 4096) + `"}`
	rec := requestThroughMux(t, &fakeAuthService{}, false, time.Hour,
		http.MethodPost, "/auth/register", body, nil)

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
			service := &fakeAuthService{registerErr: test.err}
			rec := requestThroughMux(t, service, false, time.Hour,
				http.MethodPost, "/auth/register", validRegisterBody, nil)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
			}
			assertErrorResponse(t, rec, test.err.Error())
			if !service.registerCalled {
				t.Error("Register was not called")
			}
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
			rec := requestThroughMux(t, &fakeAuthService{registerErr: test.err}, false, time.Hour,
				http.MethodPost, "/auth/register", validRegisterBody, nil)

			if rec.Code != http.StatusConflict {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusConflict)
			}
		})
	}
}

func TestRegisterInternalErrorDoesNotLeak(t *testing.T) {
	realErr := errors.New("database password: super-secret")
	rec := requestThroughMux(t, &fakeAuthService{registerErr: realErr}, false, time.Hour,
		http.MethodPost, "/auth/register", validRegisterBody, nil)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if strings.Contains(rec.Body.String(), realErr.Error()) {
		t.Errorf("response leaks internal error: %s", rec.Body.String())
	}
	assertErrorResponse(t, rec, "internal server error")
}

func TestLoginSetsCookie(t *testing.T) {
	const lifetime = 90 * time.Minute
	service := &fakeAuthService{loginToken: "test-session-token"}
	rec := requestThroughMux(t, service, false, lifetime,
		http.MethodPost, "/auth/login", validLoginBody, nil)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d; body = %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	if !service.loginCalled {
		t.Fatal("Login was not called")
	}
	if service.loginIdentifier != "testuser" || service.loginPassword != "Password1" {
		t.Errorf("Login arguments = (%q, %q), want (%q, %q)",
			service.loginIdentifier, service.loginPassword, "testuser", "Password1")
	}
	if service.registerCalled || service.authenticateCalled || service.logoutCalled {
		t.Error("unexpected auth service method was called")
	}

	cookie := findCookie(t, rec, sessionCookieName)
	if cookie.Value != service.loginToken {
		t.Errorf("cookie value = %q, want %q", cookie.Value, service.loginToken)
	}
	if !cookie.HttpOnly {
		t.Error("cookie is not HttpOnly")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("SameSite = %v, want SameSiteLaxMode", cookie.SameSite)
	}
	if cookie.Path != "/" {
		t.Errorf("Path = %q, want /", cookie.Path)
	}
	if cookie.MaxAge != int(lifetime.Seconds()) {
		t.Errorf("MaxAge = %d, want %d", cookie.MaxAge, int(lifetime.Seconds()))
	}
}

func TestLoginSecureCookieSetting(t *testing.T) {
	for _, secure := range []bool{true, false} {
		t.Run(map[bool]string{true: "secure", false: "not secure"}[secure], func(t *testing.T) {
			rec := requestThroughMux(t, &fakeAuthService{loginToken: "token"}, secure, time.Hour,
				http.MethodPost, "/auth/login", validLoginBody, nil)
			cookie := findCookie(t, rec, sessionCookieName)
			if cookie.Secure != secure {
				t.Errorf("Secure = %t, want %t", cookie.Secure, secure)
			}
		})
	}
}

func TestLoginInvalidCredentialsDoesNotSetCookie(t *testing.T) {
	rec := requestThroughMux(t, &fakeAuthService{loginErr: ErrInvalidCredentials}, false, time.Hour,
		http.MethodPost, "/auth/login", validLoginBody, nil)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	assertErrorResponse(t, rec, ErrInvalidCredentials.Error())
	assertNoCookie(t, rec, sessionCookieName)
}

func TestLoginInternalErrorDoesNotLeakOrSetCookie(t *testing.T) {
	realErr := errors.New("database password: super-secret")
	rec := requestThroughMux(t, &fakeAuthService{loginErr: realErr}, false, time.Hour,
		http.MethodPost, "/auth/login", validLoginBody, nil)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if strings.Contains(rec.Body.String(), realErr.Error()) {
		t.Errorf("response leaks internal error: %s", rec.Body.String())
	}
	assertErrorResponse(t, rec, "internal server error")
	assertNoCookie(t, rec, sessionCookieName)
}

func TestLoginMalformedJSONDoesNotCallService(t *testing.T) {
	service := &fakeAuthService{}
	rec := requestThroughMux(t, service, false, time.Hour,
		http.MethodPost, "/auth/login", `{"identifier":`, nil)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	assertErrorResponse(t, rec, "invalid request body")
	if service.loginCalled {
		t.Error("Login was called for malformed JSON")
	}
}

func TestLogoutClearsSessionCookie(t *testing.T) {
	service := &fakeAuthService{}
	rec := requestThroughMux(t, service, false, time.Hour,
		http.MethodPost, "/auth/logout", "", &http.Cookie{Name: sessionCookieName, Value: "session-token"})

	if rec.Code != http.StatusNoContent {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if !service.logoutCalled || service.logoutToken != "session-token" {
		t.Errorf("Logout called = %t with token %q, want true with token %q",
			service.logoutCalled, service.logoutToken, "session-token")
	}
	cookie := findCookie(t, rec, sessionCookieName)
	if cookie.MaxAge > 0 {
		t.Errorf("clearing cookie MaxAge = %d, want <= 0", cookie.MaxAge)
	}
	if cookie.Path != "/" {
		t.Errorf("clearing cookie Path = %q, want /", cookie.Path)
	}
}

func TestLogoutWithoutCookieStillClearsCookie(t *testing.T) {
	service := &fakeAuthService{}
	rec := requestThroughMux(t, service, false, time.Hour,
		http.MethodPost, "/auth/logout", "", nil)

	if rec.Code != http.StatusNoContent {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if service.logoutCalled {
		t.Error("Logout was called without a session cookie")
	}
	if rec.Body.Len() != 0 {
		t.Errorf("response body = %q, want empty body", rec.Body.String())
	}
	cookie := findCookie(t, rec, sessionCookieName)
	if cookie.MaxAge > 0 {
		t.Errorf("clearing cookie MaxAge = %d, want <= 0", cookie.MaxAge)
	}
	if cookie.Path != "/" {
		t.Errorf("clearing cookie Path = %q, want /", cookie.Path)
	}
}

func TestLogoutErrorReturnsGenericError(t *testing.T) {
	realErr := errors.New("database password: super-secret")
	rec := requestThroughMux(t, &fakeAuthService{logoutErr: realErr}, false, time.Hour,
		http.MethodPost, "/auth/logout", "", &http.Cookie{Name: sessionCookieName, Value: "session-token"})

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if strings.Contains(rec.Body.String(), realErr.Error()) {
		t.Errorf("response leaks internal error: %s", rec.Body.String())
	}
	assertErrorResponse(t, rec, "internal server error")
}

func TestAuthRoutesRejectGET(t *testing.T) {
	for _, path := range []string{"/auth/login", "/auth/logout", "/auth/register"} {
		t.Run(path, func(t *testing.T) {
			rec := requestThroughMux(t, &fakeAuthService{}, false, time.Hour,
				http.MethodGet, path, "", nil)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
			}
		})
	}
}

func TestCurrentUserRouteReturnsUserWithoutPasswordHash(t *testing.T) {
	createdAt := time.Date(2026, time.December, 25, 18, 0, 0, 0, time.UTC)
	userID := pgtype.UUID{Bytes: [16]byte{1, 2, 3}, Valid: true}
	service := &fakeAuthService{
		authenticateSession: Session{UserID: userID},
		currentUser: User{
			ID:           userID,
			Username:     "testuser",
			Email:        "test@example.com",
			PasswordHash: "secret-password-hash",
			CreatedAt:    createdAt,
		},
	}
	rec := requestThroughMux(t, service, false, time.Hour,
		http.MethodGet, "/auth/me", "", &http.Cookie{Name: sessionCookieName, Value: "session-token"})

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body = %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if !service.authenticateCalled || service.authenticateToken != "session-token" {
		t.Errorf("Authenticate called = %t with token %q, want true with %q",
			service.authenticateCalled, service.authenticateToken, "session-token")
	}
	if !service.currentUserCalled || service.currentUserID != userID {
		t.Errorf("CurrentUser called = %t with ID %v, want true with ID %v",
			service.currentUserCalled, service.currentUserID, userID)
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
	if len(body) != 4 {
		t.Errorf("response keys = %v, want only id, username, email, created_at", body)
	}
	if _, ok := body["password_hash"]; ok {
		t.Errorf("response contains password_hash: %s", rec.Body.String())
	}
	if _, ok := body["PasswordHash"]; ok {
		t.Errorf("response contains password hash field: %s", rec.Body.String())
	}
}

func TestCurrentUserRouteWithoutCookie(t *testing.T) {
	service := &fakeAuthService{}
	rec := requestThroughMux(t, service, false, time.Hour,
		http.MethodGet, "/auth/me", "", nil)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if service.authenticateCalled || service.currentUserCalled {
		t.Error("Authenticate or CurrentUser was called without a cookie")
	}
}

func TestCurrentUserRouteWhenUserWasDeleted(t *testing.T) {
	service := &fakeAuthService{
		authenticateSession: Session{UserID: pgtype.UUID{Bytes: [16]byte{1}, Valid: true}},
		currentUserErr:      ErrUserNotFound,
	}
	rec := requestThroughMux(t, service, false, time.Hour,
		http.MethodGet, "/auth/me", "", &http.Cookie{Name: sessionCookieName, Value: "session-token"})

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
	if !service.currentUserCalled {
		t.Error("CurrentUser was not called")
	}
}

func findCookie(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("response does not contain cookie %q", name)
	return nil
}

func assertNoCookie(t *testing.T, rec *httptest.ResponseRecorder, name string) {
	t.Helper()
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name {
			t.Errorf("response unexpectedly contains cookie %q", name)
		}
	}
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

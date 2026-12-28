package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// service methods
type authService interface {
	Register(ctx context.Context, username string, email string, password string) (User, error)
	Login(ctx context.Context, identifier string, password string) (string, error)
	Authenticate(ctx context.Context, token string) (Session, error)
	CurrentUser(ctx context.Context, userID pgtype.UUID) (User, error)
	Logout(ctx context.Context, token string) error
}

const sessionCookieName = "dumpd_session"

var (
	ErrInvalidRequestBody  = "invalid request body"
	ErrInternalServerError = "internal server error"
)

// defines a handler
type Handler struct {
	service        authService
	secureCookies  bool
	cookieLifetime time.Duration
}

// creates a new handler with the fields
func NewHandler(service authService, secureCookies bool, cookieLifetime time.Duration) *Handler {
	return &Handler{
		service:        service,
		secureCookies:  secureCookies,
		cookieLifetime: cookieLifetime,
	}
}

func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /auth/register", h.register)
	mux.HandleFunc("POST /auth/login", h.login)
	mux.HandleFunc("POST /auth/logout", h.logout)
	mux.Handle("GET /auth/me", h.RequireAuth(http.HandlerFunc(h.currentUser)))
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("writing JSON response: %v", err)
	}
}

type errorResponse struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, errorResponse{Error: message})
}

type registerRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

type userResponse struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Email     string    `json:"email"`
	CreatedAt time.Time `json:"created_at"`
}

func (h *Handler) register(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<12)

	var req registerRequest
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, ErrInvalidRequestBody)
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, ErrInvalidRequestBody)
		return
	}

	user, err := h.service.Register(r.Context(), req.Username, req.Email, req.Password)
	switch {
	case errors.Is(err, ErrUsernameTooLong),
		errors.Is(err, ErrUsernameTooShort),
		errors.Is(err, ErrUsernameContainsSpaces),
		errors.Is(err, ErrUsernameContainsAt),
		errors.Is(err, ErrEmailEmpty),
		errors.Is(err, ErrEmailNotValid),
		errors.Is(err, ErrPasswordTooShort),
		errors.Is(err, ErrPasswordTooLong):
		writeError(w, http.StatusBadRequest, err.Error())
		return

	case errors.Is(err, ErrUsernameTaken), errors.Is(err, ErrEmailTaken):
		writeError(w, http.StatusConflict, err.Error())
		return

	case err != nil:
		log.Printf("registering account: %v", err)
		writeError(w, http.StatusInternalServerError, ErrInternalServerError)
		return
	}

	writeJSON(w, http.StatusCreated, userResponse{
		ID:        user.ID.String(),
		Username:  user.Username,
		Email:     user.Email,
		CreatedAt: user.CreatedAt,
	})
}

type loginRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<12)

	var req loginRequest
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, ErrInvalidRequestBody)
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, ErrInvalidRequestBody)
		return
	}

	token, err := h.service.Login(r.Context(), req.Identifier, req.Password)

	switch {
	case errors.Is(err, ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, err.Error())
		return

	case err != nil:
		log.Printf("logging in account: %v", err)
		writeError(w, http.StatusInternalServerError, ErrInternalServerError)
		return
	}

	cookie := http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(h.cookieLifetime.Seconds()),
	}
	http.SetCookie(w, &cookie)

	w.WriteHeader(http.StatusNoContent)
}

// helper function to clear a cookie
func (h *Handler) clearCookie(w http.ResponseWriter) {
	cookie := http.Cookie{
		Name:     sessionCookieName,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	}
	http.SetCookie(w, &cookie)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookieName)
	if errors.Is(err, http.ErrNoCookie) {
		h.clearCookie(w)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		log.Printf("retrieving cookie: %v", err)
		writeError(w, http.StatusInternalServerError, ErrInternalServerError)
		return
	}

	err = h.service.Logout(r.Context(), cookie.Value)
	if err != nil {
		log.Printf("logging out: %v", err)
		writeError(w, http.StatusInternalServerError, ErrInternalServerError)
		return
	}

	h.clearCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) currentUser(w http.ResponseWriter, r *http.Request) {
	session, ok := SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	user, err := h.service.CurrentUser(r.Context(), session.UserID)
	switch {
	case errors.Is(err, ErrUserNotFound):
		writeError(w, http.StatusNotFound, "user not found")
		return
	case err != nil:
		log.Printf("finding current user: %v", err)
		writeError(w, http.StatusInternalServerError, ErrInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, userResponse{
		ID:        user.ID.String(),
		Username:  user.Username,
		Email:     user.Email,
		CreatedAt: user.CreatedAt,
	})
}

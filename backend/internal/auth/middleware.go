package auth

import (
	"context"
	"errors"
	"log"
	"net/http"
)

type sessionContextKey struct{}

// RequireAuth checks to see if there is an active session and if so allows the request to go through, if not returns an error
func (h *Handler) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "not authenticated")
			return
		}

		session, err := h.service.Authenticate(r.Context(), cookie.Value)
		switch {
		case errors.Is(err, ErrSessionNotFound) || errors.Is(err, ErrSessionExpired):
			h.clearCookie(w)
			writeError(w, http.StatusUnauthorized, "session expired")
			return

		case err != nil:
			log.Printf("checking cookie: %v", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
			return
		}

		ctx := context.WithValue(r.Context(), sessionContextKey{}, session)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Returns the active session from the context
func SessionFromContext(ctx context.Context) (Session, bool) {
	session, ok := ctx.Value(sessionContextKey{}).(Session)
	return session, ok
}

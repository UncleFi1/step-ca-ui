package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/sessions"
	"step-ui/config"
)

func newTestHandler() *Handler {
	store := sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"), []byte("0123456789abcdef"))
	return &Handler{cfg: &config.Config{}, store: store}
}

// Сообщение должно пережить редирект: записываем его в одном запросе, читаем в следующем.
func TestFlashSurvivesRedirect(t *testing.T) {
	h := newTestHandler()

	w1 := httptest.NewRecorder()
	h.flash(w1, httptest.NewRequest(http.MethodPost, "/login", nil), "err", "Неверный логин или пароль")

	r2 := httptest.NewRequest(http.MethodGet, "/login", nil)
	for _, c := range w1.Result().Cookies() {
		r2.AddCookie(c)
	}
	msgs := h.popFlash(httptest.NewRecorder(), r2)
	if len(msgs) != 1 || msgs[0].Type != "err" || msgs[0].Text != "Неверный логин или пароль" {
		t.Fatalf("flash message was lost between requests: %+v", msgs)
	}
}

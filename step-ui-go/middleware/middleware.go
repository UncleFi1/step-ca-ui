package middleware

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/gorilla/sessions"
	"step-ui/models"
	"step-ui/security"
)

const SessionTimeout = 8 * time.Hour

// PasswordKey — ключ сессии, под которым лежит security.PasswordFingerprint.
const PasswordKey = "pw"

// ChangePasswordPath — единственная страница, доступная с выданным паролем.
const ChangePasswordPath = "/change-password"

// SecurityHeaders добавляет security HTTP заголовки.
func SecurityHeaders(enableHSTS bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-XSS-Protection", "1; mode=block")
			w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
			if enableHSTS {
				w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			} else {
				w.Header().Set("Strict-Transport-Security", "max-age=0")
			}
			w.Header().Set("Content-Security-Policy",
				"default-src 'self'; script-src 'self' 'unsafe-inline'; "+
					"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "+
					"font-src 'self' https://fonts.gstatic.com; img-src 'self' data:;")
			w.Header().Del("Server")
			next.ServeHTTP(w, r)
		})
	}
}

// UserLookup возвращает пользователя по ID; для удалённого — sql.ErrNoRows.
type UserLookup func(id int) (*models.User, error)

// RequireLogin проверяет что пользователь авторизован.
//
// Сессия хранится в cookie, поэтому блокировку, удаление, смену роли и пароля она
// сама не видит: на каждом запросе сверяем её с базой.
func RequireLogin(store *sessions.CookieStore, lookup UserLookup) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sess, err := store.Get(r, "step-ui")
			if err != nil {
				log.Printf("session decode failed: remote=%s host=%s path=%s err=%v", r.RemoteAddr, r.Host, r.URL.Path, err)
				sess.Options.MaxAge = -1
				_ = sess.Save(r, w)
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			userID, ok := sess.Values["user_id"]
			if !ok || userID == nil {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			// Проверяем таймаут сессии
			if last, ok := sess.Values["last_activity"].(int64); ok {
				if time.Since(time.Unix(last, 0)) > SessionTimeout {
					sess.Values = map[interface{}]interface{}{}
					sess.Save(r, w)
					http.Redirect(w, r, "/login", http.StatusFound)
					return
				}
			}
			id, _ := userID.(int)
			user, err := lookup(id)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				// База недоступна: не пускаем, но и сессию не сбрасываем.
				log.Printf("session user lookup failed: uid=%d err=%v", id, err)
				http.Error(w, "503 Service Unavailable", http.StatusServiceUnavailable)
				return
			}
			if user == nil || !user.IsActive || sess.Values[PasswordKey] != security.PasswordFingerprint(user.PasswordHash) {
				log.Printf("session terminated: uid=%d is blocked, deleted or has a new password, remote=%s", id, r.RemoteAddr)
				sess.Values = map[interface{}]interface{}{}
				sess.Save(r, w)
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			sess.Values["username"] = user.Username
			sess.Values["role"] = user.Role
			sess.Values["last_activity"] = time.Now().Unix()
			sess.Save(r, w)
			if user.MustChangePassword && r.URL.Path != ChangePasswordPath {
				http.Redirect(w, r, ChangePasswordPath, http.StatusSeeOther)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireRole проверяет роль пользователя (viewer=1, manager=2, admin=3)
func RequireRole(minRole string, store *sessions.CookieStore) func(http.Handler) http.Handler {
	roleLevel := map[string]int{"viewer": 1, "manager": 2, "admin": 3}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sess, err := store.Get(r, "step-ui")
			if err != nil {
				log.Printf("session decode failed: remote=%s host=%s path=%s err=%v", r.RemoteAddr, r.Host, r.URL.Path, err)
				sess.Options.MaxAge = -1
				_ = sess.Save(r, w)
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			role, _ := sess.Values["role"].(string)
			if roleLevel[role] < roleLevel[minRole] {
				http.Error(w, "403 Forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

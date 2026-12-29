package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	for _, tt := range []struct {
		latest, current string
		newer, major    bool
	}{
		{"1.8.0", "1.7.1", true, false},
		{"1.10.0", "1.9.9", true, false},
		{"1.7.1", "1.7.1", false, false},
		{"1.7.0", "1.7.1", false, false},
		{"2.0.0", "1.9.9", true, true},
		{"1.9.9", "2.0.0", false, false},
		{"latest", "1.7.1", false, false},
		{"1.8.0", "dev", false, false},
	} {
		if newer, major := compareVersions(tt.latest, tt.current); newer != tt.newer || major != tt.major {
			t.Errorf("%s after %s: newer=%v major=%v", tt.latest, tt.current, newer, major)
		}
	}
}

// updateStand — стенд, где GitHub отвечает *answer, а update-state лежит в папке теста.
func updateStand(t *testing.T) (s *stand, answer *string, state func(name, text string)) {
	s = newStand(t)
	s.db.row = pageRow
	answer = new(string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *answer == "" {
			http.Error(w, "rate limit", http.StatusForbidden)
			return
		}
		w.Write([]byte(*answer))
	}))
	t.Cleanup(srv.Close)
	s.h.cfg.UpdateRepo = "owner/project"
	s.h.updates = newUpdateChecker(s.h.cfg.UpdateRepo)
	s.h.updates.api = srv.URL

	realDir, realVersion := updateStateDir, Version
	updateStateDir, Version = t.TempDir(), "1.7.1"
	t.Cleanup(func() { updateStateDir, Version = realDir, realVersion })
	return s, answer, func(name, text string) {
		if err := os.WriteFile(filepath.Join(updateStateDir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func (s *stand) page(handler http.HandlerFunc, path string) string {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	sess, _ := s.h.store.Get(r, "step-ui")
	sess.Values["user_id"], sess.Values["username"], sess.Values["role"] = 1, "admin", "admin"
	w := httptest.NewRecorder()
	handler(w, r)
	return w.Body.String()
}

func TestUpdateCheckTrustsOnlyVersions(t *testing.T) {
	s, answer, _ := updateStand(t)
	c := s.h.updates
	*answer = `{"tag_name":"v1.8.0","html_url":"https://evil.example","body":"x"}`
	if err := c.check(context.Background()); err != nil || c.latest != "1.8.0" {
		t.Fatalf("latest=%q err=%v", c.latest, err)
	}
	for _, bad := range []string{"", "not json", `{}`, `{"tag_name":"v9.9.9; rm -rf /"}`, `{"tag_name":"<script>"}`} {
		*answer = bad
		if err := c.check(context.Background()); err == nil {
			t.Errorf("%q is accepted", bad)
		}
		if st := s.h.updateStatus(); st.Latest != "1.8.0" || !st.CheckFailed || st.CheckedAt == nil {
			t.Errorf("%q: the last known version is lost: %+v", bad, st)
		}
	}
	if got := s.h.updateStatus().URL; got != "https://github.com/owner/project/releases/tag/v1.8.0" {
		t.Errorf("release link %s", got)
	}
	for _, repo := range []string{"", "owner", "owner/project/../x", "https://evil.example/a"} {
		if newUpdateChecker(repo) != nil {
			t.Errorf("repository %q is accepted", repo)
		}
	}
}

func TestUpdateNotice(t *testing.T) {
	const title, manual, retry = "Вышла версия", "./install.sh --mode update", "./auto-update.sh --now"
	last := func(result, version, reason string) string {
		return "result=" + result + "\nversion=" + version + "\nfrom=1.7.1\nreason=" + reason + "\nat=2026-12-30T03:40:00+03:00\n"
	}
	for _, tt := range []struct {
		name, latest, auto, last string
		want, not                []string
	}{
		{"up to date", "v1.7.1", "on", "", nil, []string{title}},
		{"by hand", "v1.8.0", "", "", []string{title + " 1.8.0", "Установлена 1.7.1", manual}, []string{retry, "ближайшей ночью"}},
		{"automatic", "v1.8.0", "on\n", "", []string{title + " 1.8.0", "ближайшей ночью"}, []string{manual}},
		{"switched off", "v1.8.0", "off\n", "", []string{manual}, []string{"ближайшей ночью"}},
		{"major", "v2.0.0", "on", "", []string{title + " 2.0.0", "крупное обновление", manual}, []string{"ближайшей ночью"}},
		{"rolled back", "v1.8.0", "on", last("failed", "1.8.0", "install"), []string{"возвращена версия 1.7.1", "не собралась или не запустилась", retry}, []string{"ближайшей ночью"}},
		{"postponed", "v1.8.0", "on", last("blocked", "1.8.0", "local_changes"), []string{"отложена", "изменены или добавлены вручную", retry}, nil},
		{"unknown reason", "v1.8.0", "on", last("blocked", "1.8.0", "<b>x"), []string{"подробности в журнале"}, []string{"<b>x"}},
		{"old failure", "v1.9.0", "on", last("failed", "1.8.0", "install"), []string{title + " 1.9.0", "ближайшей ночью"}, []string{retry}},
		{"broken state file", "v1.8.0", "on", "garbage", []string{"ближайшей ночью"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, answer, state := updateStand(t)
			*answer = `{"tag_name":"` + tt.latest + `"}`
			if err := s.h.updates.check(context.Background()); err != nil {
				t.Fatal(err)
			}
			if tt.auto != "" {
				state("auto", tt.auto)
			}
			if tt.last != "" {
				state("last", tt.last)
			}
			html := s.page(s.h.AdminGet, "/admin")
			if !strings.Contains(html, "</html>") {
				t.Fatal("page is cut off")
			}
			for _, part := range tt.want {
				if !strings.Contains(html, part) {
					t.Errorf("no %q", part)
				}
			}
			for _, part := range tt.not {
				if strings.Contains(html, part) {
					t.Errorf("unexpected %q", part)
				}
			}
			if strings.Contains(s.page(s.h.ProfileGet, "/profile"), title) {
				t.Error("the notice is shown outside the admin panel")
			}
		})
	}
}

func TestAboutPageShowsUpdates(t *testing.T) {
	s, answer, state := updateStand(t)
	about := func() string { return s.page(s.h.AdminAboutGet, "/admin/about") }
	if html := about(); !strings.Contains(html, "Ещё не проверялась") || !strings.Contains(html, "--enable") {
		t.Error("nothing is known yet, but the page says otherwise")
	}
	*answer = `{"tag_name":"v1.7.1"}`
	if err := s.h.updates.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	state("auto", "on")
	state("last", "result=ok\nversion=1.7.1\nfrom=1.7.0\nreason=\nat=2026-12-30T03:40:00+03:00\n")
	if html := about(); !strings.Contains(html, "· установлена") || !strings.Contains(html, "1.7.0 → 1.7.1") || !strings.Contains(html, "--disable") {
		t.Error("the last update is not shown")
	}
	state("last", "result=broken\nversion=1.7.1\nfrom=1.7.0\nreason=install\nat=2026-12-30T03:40:00+03:00\n")
	if html := about(); strings.Contains(html, "не установилась") {
		t.Error("the version is installed by hand, but the page still shows the old failure")
	}
	state("last", "result=failed\nversion=1.8.0\nfrom=1.7.1\nreason=install\nat=2026-12-30T03:40:00+03:00\n")
	if html := about(); !strings.Contains(html, "1.8.0 не установилась") {
		t.Error("the failure is not shown")
	}
	s.h.updates = nil
	if html := about(); !strings.Contains(html, "UPDATE_CHECK=false") || strings.Contains(s.page(s.h.AdminGet, "/admin"), "Вышла версия") {
		t.Error("the check is off, but the page does not say so")
	}
}

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UI только узнаёт о новой версии. Ставит её auto-update.sh на самом сервере:
// контейнеру для этого понадобился бы доступ к Docker, то есть root на всей машине.

const (
	updateCheckEvery = 6 * time.Hour
	updateRetryEvery = 30 * time.Minute
)

// updateStateDir — папка update-state из проекта, сюда пишет auto-update.sh.
var updateStateDir = "/opt/step-ui/update-state"

var (
	versionPattern = regexp.MustCompile(`^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})$`)
	repoPattern    = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)
)

type updateChecker struct {
	api    string
	client *http.Client

	mu        sync.Mutex
	latest    string // без "v", пусто — ещё не узнали
	checkedAt time.Time
	failed    bool
}

func newUpdateChecker(repo string) *updateChecker {
	if !repoPattern.MatchString(repo) {
		log.Printf("updates: UPDATE_REPO %q is not owner/name, checks are off", repo)
		return nil
	}
	return &updateChecker{
		api:    "https://api.github.com/repos/" + repo + "/releases/latest",
		client: &http.Client{Timeout: 20 * time.Second},
	}
}

// StartUpdateChecker узнаёт о новых версиях сразу после запуска и дальше по расписанию.
func (h *Handler) StartUpdateChecker() {
	if h.updates == nil {
		return
	}
	go func() {
		for {
			wait := updateCheckEvery
			if err := h.updates.check(context.Background()); err != nil {
				log.Printf("updates: %v", err)
				wait = updateRetryEvery
			}
			time.Sleep(wait)
		}
	}()
}

func (c *updateChecker) check(ctx context.Context) error {
	latest, err := c.fetch(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failed = err != nil
	if err == nil {
		c.latest, c.checkedAt = latest, time.Now()
	}
	return err
}

func (c *updateChecker) fetch(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.api, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "step-ca-ui")
	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub answered %s", resp.Status)
	}
	var release struct {
		Tag string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&release); err != nil {
		return "", fmt.Errorf("GitHub answer: %w", err)
	}
	if !versionPattern.MatchString(release.Tag) {
		return "", errors.New("the latest release is not named like v1.2.3")
	}
	return strings.TrimPrefix(release.Tag, "v"), nil
}

// parseVersion возвращает false, если это не версия вида 1.2.3.
func parseVersion(s string) (v [3]int, ok bool) {
	m := versionPattern.FindStringSubmatch(s)
	if m == nil {
		return v, false
	}
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, true
}

// compareVersions сообщает, новее ли latest и отличается ли у неё первая цифра.
func compareVersions(latest, current string) (newer, major bool) {
	l, ok1 := parseVersion(latest)
	c, ok2 := parseVersion(current)
	if !ok1 || !ok2 {
		return false, false
	}
	for i := range l {
		if l[i] != c[i] {
			return l[i] > c[i], l[0] > c[0]
		}
	}
	return false, false
}

// UpdateStatus — всё, что админ-панель показывает об обновлениях.
type UpdateStatus struct {
	Enabled     bool // проверка новых версий включена
	Current     string
	Latest      string
	URL         string
	CheckedAt   *time.Time
	CheckFailed bool
	Newer       bool
	Major       bool // первая цифра другая, сама такая версия не ставится
	Auto        bool // auto-update.sh включён на сервере
	Problem     string
	Last        *LastUpdate
}

// LastUpdate — итог последнего запуска auto-update.sh, у которого была работа.
type LastUpdate struct {
	Result  string // ok, blocked, failed, broken
	Version string
	From    string
	Reason  string
	At      time.Time
}

var updateReasons = map[string]string{
	"no_git":        "папка проекта на сервере не связана с репозиторием Git",
	"local_changes": "файлы в папке проекта на сервере изменены или добавлены вручную",
	"disk":          "на сервере меньше 2 ГБ свободного места",
	"download":      "не удалось скачать версию с GitHub",
	"bad_release":   "номер версии в релизе не совпадает с его названием",
	"backup":        "не удалось сделать бэкап",
	"install":       "новая версия не собралась или не запустилась",
	"interrupted":   "обновление прервалось на середине",
}

func (h *Handler) updateStatus() *UpdateStatus {
	st := &UpdateStatus{Current: Version, Enabled: h.updates != nil}
	st.Auto, st.Last = readUpdateState(updateStateDir)
	if st.Last != nil && st.Last.Result != "ok" {
		// Версию уже поставили вручную, прошлая неудача не важна.
		if newer, _ := compareVersions(st.Last.Version, st.Current); !newer {
			st.Last = nil
		}
	}
	if !st.Enabled {
		return st
	}
	h.updates.mu.Lock()
	st.Latest, st.CheckFailed = h.updates.latest, h.updates.failed
	if !h.updates.checkedAt.IsZero() {
		at := h.updates.checkedAt
		st.CheckedAt = &at
	}
	h.updates.mu.Unlock()
	if st.Latest == "" {
		return st
	}
	st.URL = "https://github.com/" + h.cfg.UpdateRepo + "/releases/tag/v" + st.Latest
	st.Newer, st.Major = compareVersions(st.Latest, st.Current)
	if st.Newer && st.Last != nil && st.Last.Version == st.Latest && st.Last.Result != "ok" {
		st.Problem = updateReasons[st.Last.Reason]
		if st.Problem == "" {
			st.Problem = "подробности в журнале на сервере"
		}
	}
	return st
}

// readUpdateState читает файлы, которые оставил auto-update.sh. Их может не быть.
func readUpdateState(dir string) (auto bool, last *LastUpdate) {
	raw, _ := os.ReadFile(filepath.Join(dir, "auto"))
	auto = strings.TrimSpace(string(raw)) == "on"

	fields, err := readKeyValues(filepath.Join(dir, "last"))
	if err != nil {
		return auto, nil
	}
	at, err := time.Parse(time.RFC3339, fields["at"])
	if err != nil || fields["result"] == "" {
		return auto, nil
	}
	return auto, &LastUpdate{
		Result: fields["result"], Version: fields["version"], From: fields["from"], Reason: fields["reason"], At: at,
	}
}

// readKeyValues читает файл из строк "ключ=значение", которые пишут скрипты на сервере.
func readKeyValues(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			fields[key] = value
		}
	}
	return fields, nil
}

package handlers

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/template"
	"time"

	"github.com/go-chi/chi/v5"
	appdb "step-ui/db"
	"step-ui/models"
	"step-ui/security"
)

const (
	winMaxMachines = 500 // в одном списке
	winMaxName     = 64  // предел X.509 для основного имени (CN)
	winMaxExtra    = 20  // других имён у одной машины
	winSetup       = "templates/windows_setup.ps1"
	winClient      = "templates/windows_client.ps1"
	winScriptFile  = "step-ca-windows.ps1"
	winCodeFile    = "step-ca-code.txt"
)

var winCodeTTL = map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

// winCertHours — срок сертификата в часах. Машина продлевает его сама, поэтому десяти лет здесь
// нет. Месяца тоже: каждый такой сертификат сразу считался бы скоро истекающим.
var winCertHours = map[string]int{"4380h": 4380, "8760h": 8760}

var dnsName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// winNameOK: последняя часть имени не бывает числом. Такое «имя» — адрес с опечаткой, и Windows
// прочитала бы его по-своему.
func winNameOK(name string) bool {
	return dnsName.MatchString(name) && strings.Trim(name[strings.LastIndexByte(name, '.')+1:], "0123456789") != ""
}

type winCodeView struct {
	models.WinCode
	Machines []string // кто ещё не получил сертификат по этому коду
	Working  int      // сколько из них уже работает с прежним сертификатом
}

func (h *Handler) WindowsGet(w http.ResponseWriter, r *http.Request) {
	data := h.base(w, r, "windows")
	machines, err := appdb.GetWinMachines(h.db)
	var codes []*winCodeView
	for _, m := range machines {
		if m.CodeID == "" || m.CodeKey != "" || err != nil { // по коду уже выдан сертификат
			continue
		}
		i := slices.IndexFunc(codes, func(c *winCodeView) bool { return c.ID == m.CodeID })
		if i < 0 {
			var code *models.WinCode
			if code, err = appdb.GetWinCode(h.db, m.CodeID); code == nil {
				continue // срок вышел
			}
			codes, i = append(codes, &winCodeView{WinCode: *code}), len(codes)
		}
		codes[i].Machines = append(codes[i].Machines, m.Name)
		if h.winRenewsItself(m) {
			codes[i].Working++
		}
	}
	slices.SortFunc(codes, func(a, b *winCodeView) int { return b.ExpiresAt.Compare(a.ExpiresAt) })
	h.showDBError(data, err)
	live := map[string]bool{}
	for _, c := range codes {
		live[c.ID] = true
	}
	data["Machines"], data["Codes"], data["LiveCodes"], data["MachinesURL"] = machines, codes, live, h.absoluteURL(r, "")
	h.render(w, "windows", data)
}

// winRenewsItself: машина получит новые имена и настройки сама. С отозванным или истёкшим
// сертификатом ей нужен скрипт.
func (h *Handler) winRenewsItself(m *models.WinMachine) bool {
	if m.Status != appdb.WinActive || m.ExpiresAt == nil || m.ExpiresAt.Before(time.Now()) {
		return false
	}
	c, err := appdb.GetCertBySerial(h.db, m.Serial)
	return err == nil && (c == nil || c.Status != appdb.CertRevoked)
}

// WindowsPost добавляет машины и выдаёт на них один код.
func (h *Handler) WindowsPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/windows") {
		return
	}
	n, kept, err := h.addWinMachines(r)
	text := fmt.Sprintf("Готово, машин в списке: %d. Что делать дальше, написано ниже", n)
	if kept > 0 {
		text += fmt.Sprintf(". Были в списке и раньше: %d, у них добавились только новые имена. Остальное меняет кнопка «Изменить»", kept)
	}
	if err != nil {
		h.flash(w, r, "err", "Машины не добавлены: "+err.Error())
	} else {
		h.flash(w, r, "ok", text)
	}
	http.Redirect(w, r, "/windows", http.StatusSeeOther)
}

// addWinMachines возвращает, сколько машин в списке и сколько из них сохранили прежние настройки.
func (h *Handler) addWinMachines(r *http.Request) (int, int, error) {
	list, err := parseWinList(r.FormValue("machines"))
	if err != nil {
		return 0, 0, err
	}
	ttl, hours := winCodeTTL[r.FormValue("code_ttl")], winCertHours[r.FormValue("duration")]
	if ttl == 0 || hours == 0 {
		return 0, 0, errors.New("выберите срок из списка")
	}
	site := ""
	if r.FormValue("iis") == "on" {
		if site = trimStr(r.FormValue("iis_site")); site == "" || len(site) > 200 || strings.ContainsAny(site, "\r\n") {
			return 0, 0, errors.New("укажите сайт IIS")
		}
	}
	known, err := h.knownWinMachines()
	if err != nil {
		return 0, 0, err
	}
	kept := 0
	for _, m := range list {
		m.CertHours, m.RDP, m.IISSite = hours, r.FormValue("rdp") == "on", site
		old := known[m.Name]
		if old == nil {
			continue
		}
		if err := h.checkWinBlocked(r, old); err != nil {
			return 0, 0, err
		}
		if r.FormValue("replace") != "on" {
			if err := keepWinSettings(m, old); err != nil {
				return 0, 0, err
			}
			kept++
		}
	}
	code := &models.WinCode{
		ID: security.GenerateToken()[:32], Secret: security.GenerateToken(),
		CreatedBy: h.sessionInfo(r).Username, ExpiresAt: time.Now().Add(ttl),
	}
	if err := appdb.CreateWinCode(h.db, code); err != nil {
		log.Printf("windows: %v", err)
		return 0, 0, errors.New("база данных не ответила")
	}
	for _, m := range list {
		m.ID, m.CodeID = security.GenerateToken()[:32], code.ID
		if err := appdb.AddWinMachine(h.db, m, h.sessionInfo(r).Role == "admin"); err != nil {
			log.Printf("windows: %s: %v", m.Name, err)
			if errors.Is(err, appdb.ErrWinBlocked) { // отключили, пока сохраняли список
				return 0, 0, fmt.Errorf("%s отключена, список сохранён не весь", m.Name)
			}
			return 0, 0, fmt.Errorf("на машине %s база данных не ответила, список сохранён не весь", m.Name)
		}
	}
	h.auditSecurity(r, fmt.Sprintf("windows.add code=%s machines=%d first=%s", code.ID, len(list), list[0].Name))
	return len(list), kept, nil
}

func (h *Handler) knownWinMachines() (map[string]*models.WinMachine, error) {
	list, err := appdb.GetWinMachines(h.db)
	if err != nil {
		log.Printf("windows: %v", err)
		return nil, errors.New("база данных не ответила")
	}
	known := make(map[string]*models.WinMachine, len(list))
	for _, m := range list {
		known[m.Name] = m
	}
	return known, nil
}

// checkWinBlocked: вернуть в работу машину, которую отключил администратор, может только он, и
// только когда её прежний сертификат отозван.
func (h *Handler) checkWinBlocked(r *http.Request, m *models.WinMachine) error {
	switch {
	case m.Status != appdb.WinBlocked:
		return nil
	case h.sessionInfo(r).Role != "admin":
		return fmt.Errorf("%s отключил администратор, вернуть её может только он", m.Name)
	case m.Serial != "" || m.NextSerial != "":
		return fmt.Errorf("прежний сертификат %s ещё не отозван. Сначала нажмите у неё «Отключить» ещё раз", m.Name)
	}
	return nil
}

// keepWinSettings: машине, которая уже в списке, повторное добавление только добавляет имена.
// Иначе, следуя совету «добавьте это имя машине», администратор стёр бы прежние имена и отключил
// IIS, а сайты остались бы без подходящего сертификата.
func keepWinSettings(m, old *models.WinMachine) error {
	extra := strings.Fields(old.ExtraNames)
	for _, n := range strings.Fields(m.ExtraNames) {
		if !slices.Contains(extra, n) {
			extra = append(extra, n)
		}
	}
	if len(extra) > winMaxExtra {
		return fmt.Errorf("у машины %s вместе с прежними больше %d дополнительных имён", m.Name, winMaxExtra)
	}
	m.ExtraNames, m.CertHours, m.RDP, m.IISSite = strings.Join(extra, " "), old.CertHours, old.RDP, old.IISSite
	return nil
}

// parseWinList разбирает список: имя машины, после точки с запятой — другие её имена и адреса.
func parseWinList(text string) ([]*models.WinMachine, error) {
	var list []*models.WinMachine
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" {
			continue
		}
		name, rest, _ := strings.Cut(line, ";")
		if name = strings.TrimSpace(name); !winNameOK(name) || net.ParseIP(name) != nil {
			return nil, fmt.Errorf("«%s» не похоже на имя машины", name)
		}
		if len(name) > winMaxName {
			return nil, fmt.Errorf("имя %s длиннее %d знаков", name, winMaxName)
		}
		if seen[name] {
			return nil, fmt.Errorf("%s указана дважды", name)
		}
		seen[name] = true
		m := &models.WinMachine{Name: name}
		var extra []string
		for _, n := range strings.FieldsFunc(rest, func(c rune) bool { return c == ',' || c == ';' || c == ' ' || c == '\t' }) {
			if ip := net.ParseIP(n); ip != nil {
				n = ip.String()
			} else if len(n) > 253 || !winNameOK(n) {
				return nil, fmt.Errorf("«%s» у машины %s не похоже на имя или адрес", n, name)
			}
			if !slices.Contains(winNames(m), n) && !slices.Contains(extra, n) {
				extra = append(extra, n)
			}
		}
		if len(extra) > winMaxExtra {
			return nil, fmt.Errorf("у машины %s больше %d дополнительных имён", name, winMaxExtra)
		}
		m.ExtraNames = strings.Join(extra, " ")
		list = append(list, m)
	}
	if len(list) == 0 {
		return nil, errors.New("список пуст")
	}
	if len(list) > winMaxMachines {
		return nil, fmt.Errorf("в списке больше %d машин, разделите его", winMaxMachines)
	}
	return list, nil
}

// winMachineFromURL возвращает nil, если машины нет или база не ответила.
func (h *Handler) winMachineFromURL(r *http.Request) *models.WinMachine {
	m, err := appdb.GetWinMachine(h.db, chi.URLParam(r, "id"))
	if err != nil {
		log.Printf("windows: %v", err)
	}
	return m
}

// WindowsBlock отзывает сертификат машины и больше не выдаёт ей новых.
func (h *Handler) WindowsBlock(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/windows") {
		return
	}
	if m := h.winMachineFromURL(r); m == nil {
		h.flash(w, r, "err", "Машина не найдена")
	} else if err := h.blockWinMachine(r, m.ID); err != nil {
		h.flash(w, r, "err", m.Name+": "+err.Error())
	} else {
		h.flash(w, r, "ok", m.Name+" отключена, её сертификат отозван")
	}
	http.Redirect(w, r, "/windows", http.StatusSeeOther)
}

func (h *Handler) blockWinMachine(r *http.Request, id string) error {
	// Запрещаем ещё до очереди: иначе её могла бы занимать сама эта машина. Отзыв идёт потом и
	// может не пройти, если CA не отвечает.
	err := appdb.BlockWinMachine(h.db, id)
	certFilesMu.Lock()
	defer certFilesMu.Unlock()
	var m *models.WinMachine
	if err == nil { // перечитываем: пока ждали, машина могла получить новый сертификат
		m, err = appdb.GetWinMachine(h.db, id)
	}
	if err == nil && m == nil {
		return errors.New("машина не найдена")
	}
	if err != nil {
		log.Printf("windows: block %s: %v", id, err)
		return errors.New("база данных не ответила, повторите")
	}
	by := h.sessionInfo(r).Username
	h.auditSecurity(r, "windows.block name="+m.Name)
	// Прежние сертификаты после продления действуют ещё до трети срока, поэтому отзываем и их.
	live, err := appdb.GetLiveCertsByPath(h.db, h.winCertPath(m.Name))
	if err != nil {
		log.Printf("windows: block %s: %v", m.Name, err)
		return errWinNotRevoked
	}
	serials := []string{m.Serial, m.NextSerial}
	for _, c := range live {
		serials = append(serials, c.Serial)
	}
	slices.Sort(serials)
	for _, serial := range slices.Compact(serials) {
		if serial == "" {
			continue
		}
		if err := h.revokeWinCert(m.Name, serial, "Машину отключает "+by); err != nil {
			log.Printf("windows: revoke %s serial=%s: %v", m.Name, serial, err)
			return errWinNotRevoked
		}
	}
	if err := appdb.ForgetWinCerts(h.db, m.ID); err != nil {
		log.Printf("windows: block %s: %v", m.Name, err)
	}
	return nil
}

var errWinNotRevoked = errors.New("новых сертификатов она не получит, но прежние отозвать не удалось. Нажмите «Отключить» ещё раз")

// WindowsDelete убирает из списка машину, у которой нет действующего сертификата.
func (h *Handler) WindowsDelete(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/windows") {
		return
	}
	certFilesMu.Lock()
	defer certFilesMu.Unlock()
	m := h.winMachineFromURL(r)
	switch {
	case m == nil:
		h.flash(w, r, "err", "Машина не найдена")
	case m.Status == appdb.WinBlocked && h.sessionInfo(r).Role != "admin":
		h.flash(w, r, "err", m.Name+" отключил администратор, убрать её может только он")
	case m.Serial != "" || m.NextSerial != "":
		h.flash(w, r, "err", "Сначала отключите "+m.Name+": иначе её сертификат останется действующим")
	default:
		if err := appdb.DeleteWinMachine(h.db, m.ID); err != nil {
			h.saveFailed(w, r, err)
			break
		}
		h.auditSecurity(r, "windows.delete name="+m.Name)
		h.flash(w, r, "ok", m.Name+" убрана из списка")
	}
	http.Redirect(w, r, "/windows", http.StatusSeeOther)
}

// WindowsScript отдаёт архив: скрипт и отдельно секрет к нему. Пока код действует, архив можно
// скачать повторно.
func (h *Handler) WindowsScript(w http.ResponseWriter, r *http.Request) {
	code, err := appdb.GetWinCode(h.db, chi.URLParam(r, "id"))
	if err == nil && code == nil {
		h.flash(w, r, "err", "Срок этого кода вышел. Добавьте машины в список ещё раз")
		http.Redirect(w, r, "/windows", http.StatusSeeOther)
		return
	}
	var archive []byte
	if err == nil {
		archive, err = h.winArchive(code, h.absoluteURL(r, ""))
	}
	if err != nil {
		log.Printf("windows: script: %v", err)
		h.flash(w, r, "err", "Скрипт не собран, подробности в журнале сервера")
		http.Redirect(w, r, "/windows", http.StatusSeeOther)
		return
	}
	h.auditSecurity(r, "windows.script_download code="+code.ID)
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", attachment("step-ca-windows.zip"))
	w.Header().Set("Cache-Control", "no-store")
	w.Write(archive)
}

// winArchive: секрет лежит отдельным файлом, потому что текст скрипта Windows PowerShell пишет в
// журнал событий, а его может прочитать любой, кто вошёл на машину.
func (h *Handler) winArchive(code *models.WinCode, uiURL string) ([]byte, error) {
	script, err := h.winScript(code, uiURL)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for _, f := range []struct {
		name string
		data []byte
	}{{winScriptFile, script}, {winCodeFile, []byte(code.Secret + "\r\n")}} {
		w, err := z.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: time.Now()})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (h *Handler) winScript(code *models.WinCode, uiURL string) ([]byte, error) {
	root, err := readPEMCert(h.cfg.RootCert)
	if err != nil {
		return nil, err
	}
	// Свой сертификат интерфейс выписывает себе сам, Windows ему не доверяет: скрипт сверит его
	// с этим образцом. За прокси сертификат другой, он проверяется как всегда, корень вашего CA
	// скрипт к этому времени уже добавил.
	pin := ""
	if own, err := readPEMCert(h.cfg.SSLCert); err == nil {
		pin = strings.ToUpper(hex.EncodeToString(own.Raw))
	}
	client, err := os.ReadFile(winClient)
	if err != nil {
		return nil, err
	}
	t, err := template.New(filepath.Base(winSetup)).Funcs(template.FuncMap{"ps": psString}).ParseFiles(winSetup)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := t.Execute(&out, map[string]string{
		"URL": uiURL, "Code": code.ID, "CodeFile": winCodeFile, "Pin": pin, "Version": Version,
		"Client":  strings.TrimSpace(string(client)),
		"Root":    base64.StdEncoding.EncodeToString(root.Raw),
		"Expires": code.ExpiresAt.Local().Format("2006-01-02 15:04"),
	}); err != nil {
		return nil, err
	}
	// Без BOM Windows PowerShell 5.1 прочитает кириллицу в кодировке системы, а переносы
	// строк нужны привычные для Windows.
	text := strings.ReplaceAll(strings.ReplaceAll(out.String(), "\r\n", "\n"), "\n", "\r\n")
	return append([]byte("\xef\xbb\xbf"), text...), nil
}

// psString — строка PowerShell в одинарных кавычках. Типографские кавычки PowerShell считает
// такими же, поэтому удваиваем и их.
func psString(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, c := range s {
		if strings.ContainsRune("'‘’‚‛", c) {
			b.WriteRune(c)
		}
		b.WriteRune(c)
	}
	b.WriteByte('\'')
	return b.String()
}

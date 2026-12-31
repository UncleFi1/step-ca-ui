package handlers

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	appdb "step-ui/db"
	"step-ui/models"
	"step-ui/security"
)

// Проверка без подмен: хранилища сертификатов, IIS, удалённый рабочий стол и планировщик заданий
// настоящие. Она меняет машину, на которой идёт, поэтому работает только на одноразовых машинах
// GitHub (.github/workflows/windows.yml). На любой другой пропускается.

type realWin struct {
	*winStand
	name  string
	roots *x509.CertPool
}

// winState — что стоит на машине на самом деле.
type winState struct {
	Thumbprint  string   `json:"thumbprint"`
	Problem     string   `json:"problem"`
	Export      string   `json:"export"`
	KeyFile     string   `json:"keyFile"`
	KeyOwner    string   `json:"keyOwner"`
	KeyAccess   []string `json:"keyAccess"`
	Mine        []string `json:"mine"`
	Stores      []string `json:"stores"`
	Requests    int      `json:"requests"`
	Bindings    []string `json:"bindings"`
	RDP         string   `json:"rdp"`
	Task        string   `json:"task"`
	TaskResult  int      `json:"taskResult"`
	TaskAccess  string   `json:"taskAccess"`
	TaskWriters []string `json:"taskWriters"`
	Writers     []string `json:"writers"`
	Owners      []string `json:"owners"`
	Log         string   `json:"log"`
}

func (s winState) log(t *testing.T) {
	t.Helper()
	t.Logf("problem %q, key %s of %s %v, bindings %v, task %s %s, folder writers %v, owners %v", s.Problem, s.KeyFile, s.KeyOwner, s.KeyAccess, s.Bindings, s.Task, s.TaskAccess, s.Writers, s.Owners)
}

const winStateScript = `
Import-Module WebAdministration
$dir = "$env:ProgramFiles\Step-CA UI"
$config = Get-Content "$dir\config.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$cert = Get-Item "Cert:\LocalMachine\My\$($config.thumbprint)"
$key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
$file = Get-ChildItem "$env:ProgramData\Microsoft\Crypto" -Recurse -Force -Filter $key.Key.UniqueName -ErrorAction SilentlyContinue | Select-Object -First 1
$sid = [Security.Principal.SecurityIdentifier]
$task = Get-ScheduledTask -TaskName 'Step-CA UI'
$service = New-Object -ComObject Schedule.Service
$service.Connect()
$access = $service.GetFolder('\').GetTask('Step-CA UI').GetSecurityDescriptor(5)
$files = @($dir) + @(Get-ChildItem -LiteralPath $dir -Force | ForEach-Object { $_.FullName })
@{
    thumbprint = $config.thumbprint; problem = [string]$config.problem
    export = [string]$key.Key.ExportPolicy; keyFile = $file.FullName
    keyOwner = [string](Get-Acl -LiteralPath $file.FullName).GetOwner($sid)
    keyAccess = @((Get-Acl -LiteralPath $file.FullName).GetAccessRules($true, $true, $sid) | ForEach-Object { "$($_.IdentityReference) $($_.FileSystemRights)" } | Sort-Object)
    mine = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.FriendlyName -eq 'Step-CA UI' } | ForEach-Object { $_.Thumbprint })
    stores = @('Root', 'CA' | ForEach-Object { $s = $_; Get-ChildItem "Cert:\LocalMachine\$s" | ForEach-Object { "$s $($_.Thumbprint)" } })
    requests = @(Get-ChildItem Cert:\LocalMachine\REQUEST -ErrorAction SilentlyContinue).Count
    bindings = @(Get-WebBinding -Protocol https | ForEach-Object { "$($_.bindingInformation)|$($_.sslFlags)|$($_.certificateHash)" })
    rdp = [string](Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'").SSLCertificateSHA1Hash
    task = "$($task.Principal.UserId) $($task.State)"
    taskResult = $service.GetFolder('\').GetTask('Step-CA UI').LastTaskResult
    taskAccess = $access
    taskWriters = @((New-Object Security.AccessControl.RawSecurityDescriptor $access).DiscretionaryAcl | Where-Object { $_.AceType -eq 'AccessAllowed' -and ($_.AccessMask -band 0x500D0116) } | ForEach-Object { [string]$_.SecurityIdentifier } | Sort-Object -Unique)
    writers = @($files | ForEach-Object { (Get-Acl -LiteralPath $_).GetAccessRules($true, $true, $sid) } | Where-Object { $_.AccessControlType -eq 'Allow' -and ([int]$_.FileSystemRights -band 0x500D0116) } | ForEach-Object { [string]$_.IdentityReference } | Sort-Object -Unique)
    # Владелец меняет права на файл, если строки OWNER RIGHTS (S-1-3-4) в них нет.
    owners = @($files | ForEach-Object { $a = Get-Acl -LiteralPath $_; if (-not ($a.GetAccessRules($true, $true, $sid) | Where-Object { $_.IdentityReference -eq 'S-1-3-4' })) { [string]$a.GetOwner($sid) } } | Sort-Object -Unique)
    log = [string](Get-Content "$dir\log.txt" -Raw -Encoding UTF8)
} | ConvertTo-Json -Compress
`

// winClientFunctions загружает функции установленного клиента, но не запускает проверку.
const winClientFunctions = `
$text = Get-Content "$env:ProgramFiles\Step-CA UI\client.ps1" -Raw -Encoding UTF8
. ([scriptblock]::Create($text.Substring(0, $text.LastIndexOf('try { Update-StepCertificate }'))))
`

func (w *realWin) ps(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "step.ps1")
	if err := os.WriteFile(path, []byte("\xef\xbb\xbf$ErrorActionPreference = 'Stop'\r\n"+script), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
		"[Console]::OutputEncoding=[Text.Encoding]::UTF8; try { & "+psString(path)+" } catch { 'FAILED: ' + $_.Exception.Message + $_.ScriptStackTrace; exit 1 }").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// asUser выполняет скрипт от имени stepuser, обычного пользователя этой машины.
func (w *realWin) asUser(t *testing.T, script string) string {
	t.Helper()
	const path = `C:\stepuser.ps1` // отсюда его прочитает любой пользователь
	if err := os.WriteFile(path, []byte("\xef\xbb\xbf\"as $env:USERNAME\"\r\n"+script), 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	out := w.ps(t, `
$start = New-Object Diagnostics.ProcessStartInfo "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe", '-NoProfile -NonInteractive -File `+path+`'
$start.UserName = 'stepuser'
$start.Domain = $env:COMPUTERNAME
$start.Password = ConvertTo-SecureString $env:STEPCHECK -AsPlainText -Force
$start.LoadUserProfile = $true
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardOutput = $true
$start.WorkingDirectory = 'C:\'
$process = [Diagnostics.Process]::Start($start)
$process.StandardOutput.ReadToEnd()
$process.WaitForExit()
"exit $($process.ExitCode)"`)
	t.Log(out)
	if !strings.HasPrefix(out, "as stepuser") {
		t.Error("the script did not run as an ordinary user")
	}
	return out
}

func (w *realWin) state(t *testing.T) winState {
	t.Helper()
	var s winState
	out := w.ps(t, winStateScript)
	if err := json.Unmarshal([]byte(out[max(0, strings.IndexByte(out, '{')):]), &s); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return s
}

func (w *realWin) machine() *models.WinMachine { return w.db.machines[w.name] }

// list меняет машину в списке, как кнопка «Изменить», и возвращает новый код.
func (w *realWin) list(t *testing.T, extra ...string) *models.WinCode {
	t.Helper()
	form := url.Values{
		"machines": {w.name + "; " + strings.Join(extra, " ")}, "duration": {"8760h"}, "code_ttl": {"24h"},
		"rdp": {"on"}, "iis": {"on"}, "iis_site": {"Default Web Site"}, "replace": {"on"},
	}
	if text := w.as("admin", w.h.WindowsPost, "", form.Encode()); !strings.HasPrefix(text, "ok: ") {
		t.Fatalf("list: %s", text)
	}
	return w.db.codes[w.machine().CodeID]
}

// setup делает то же, что администратор: распаковывает скачанный архив и вставляет готовую команду.
func (w *realWin) setup(t *testing.T, code *models.WinCode, command string) {
	t.Helper()
	if err := os.Chdir(".."); err != nil { // шаблоны лежат рядом с handlers
		t.Fatal(err)
	}
	archive, err := w.h.winArchive(code, w.srv.URL)
	os.Chdir("handlers")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "step-ca-windows.zip"), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	w.ps(t, "Expand-Archive -LiteralPath "+psString(filepath.Join(dir, "step-ca-windows.zip"))+" -DestinationPath "+psString(dir))
	for _, f := range []string{winScriptFile, winCodeFile} { // так Windows отмечает скачанное из интернета
		if err := os.WriteFile(filepath.Join(dir, f)+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "cmd.exe")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader("@echo off\r\nchcp 65001 >nul\r\n" + command + "\r\nexit\r\n")
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("%s: %v", command, err)
	}
}

// daily запускает ежедневное задание в планировщике и ждёт, пока оно закончится.
func (w *realWin) daily(t *testing.T, result string) winState {
	t.Helper()
	started := time.Now()
	out := w.ps(t, `
# Время запуска берём у самого планировщика: Get-ScheduledTaskInfo в Server 2022 путает секунды.
$service = New-Object -ComObject Schedule.Service
$service.Connect()
$folder = $service.GetFolder('\')
$before = $folder.GetTask('Step-CA UI').LastRunTime
$start = Get-Date
[void]$folder.GetTask('Step-CA UI').Run($null)
for ($i = 0; $i -lt 200; $i++) {
    Start-Sleep -Milliseconds 300
    $task = $folder.GetTask('Step-CA UI')
    if ($task.LastRunTime -ne $before -and $task.State -eq 3) { break }
}
"$($task.LastTaskResult) before $before, started $start, ran $($task.LastRunTime), now $(Get-Date), state $($task.State), checks $i"`)
	s := w.state(t)
	if took := time.Since(started); took > 20*time.Second {
		t.Logf("slow: %s, %s\n%s", took, out, s.Log)
	}
	if got, _, _ := strings.Cut(out, " "); got != result || strings.HasSuffix(out, "checks 200") {
		t.Fatalf("the task ended with %s, want %s\n%s", out, result, s.Log)
	}
	return s
}

func thumbprint(raw []byte) string { return fmt.Sprintf("%X", sha1.Sum(raw)) }

// verify проверяет сертификат так же, как браузер, который доверяет только корню.
func (w *realWin) verify(state tls.ConnectionState, name string) (string, error) {
	chain := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		chain.AddCert(c)
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: name, Roots: w.roots, Intermediates: chain})
	return thumbprint(state.PeerCertificates[0].Raw), err
}

// web подключается к сайту и возвращает отпечаток сертификата, который он показал.
func (w *realWin) web(t *testing.T, port int, name string) (string, error) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 20 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{ServerName: name, InsecureSkipVerify: true})
	if err != nil {
		t.Errorf("site %s:%d: %v", name, port, err)
		return "", err
	}
	defer conn.Close()
	return w.verify(conn.ConnectionState(), name)
}

// desktop подключается к удалённому рабочему столу и возвращает отпечаток его сертификата.
func (w *realWin) desktop(t *testing.T) (string, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:3389", 20*time.Second)
	if err != nil {
		t.Errorf("remote desktop: %v", err)
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	conn.Write([]byte{3, 0, 0, 19, 14, 224, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0})
	reply := make([]byte, 19)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[11] != 2 {
		t.Errorf("remote desktop refused TLS: %v %v", err, reply)
		return "", err
	}
	c := tls.Client(conn, &tls.Config{ServerName: w.name, InsecureSkipVerify: true})
	if err := c.Handshake(); err != nil {
		t.Errorf("remote desktop: %v", err)
		return "", err
	}
	return w.verify(c.ConnectionState(), w.name)
}

// healthy: сертификат из списка стоит везде, где должен, и ошибок нет.
func (w *realWin) healthy(t *testing.T, s winState) {
	t.Helper()
	m := w.machine()
	cert, err := parsePEMCert([]byte(m.CertPEM))
	if err != nil {
		t.Fatalf("%v: %+v", err, m)
	}
	want := thumbprint(cert.Raw)
	if m.Status != appdb.WinActive || m.LastError != "" || !strings.Contains(m.OS, "Windows") || s.Problem != "" {
		t.Errorf("machine: status %s, error %q, OS %q, problem %q", m.Status, m.LastError, m.OS, s.Problem)
	}
	if s.Thumbprint != want || s.RDP != want || !slices.Contains(s.Bindings, "*:443:|0|"+want) {
		t.Errorf("want %s everywhere: config %s, RDP %s, IIS %v", want, s.Thumbprint, s.RDP, s.Bindings)
	}
	for _, name := range certNames(cert) {
		if got, err := w.web(t, 443, name); got != want || err != nil {
			t.Errorf("https://%s shows %s: %v", name, got, err)
		}
	}
	if got, err := w.desktop(t); got != want || err != nil {
		t.Errorf("remote desktop shows %s, want %s: %v", got, want, err)
	}
	if s.Export != "None" || s.Requests != 0 {
		t.Errorf("key export policy %q, unfinished requests %d", s.Export, s.Requests)
	}
	trusted := []string{"S-1-5-18", "S-1-5-32-544"}
	if !slices.Equal(s.Writers, trusted) || len(s.Owners) != 0 {
		t.Errorf("the script that runs as SYSTEM can be changed by %v and its owner %v", s.Writers, s.Owners)
	}
	if !slices.Equal(s.TaskWriters, trusted) || !strings.Contains(s.TaskAccess, ";;;OW)") {
		t.Errorf("the task can be changed: %s", s.TaskAccess)
	}
	// Система, администраторы и служба удалённых рабочих столов, больше никто.
	limited := slices.Contains(trusted, s.KeyOwner) // владелец может вернуть себе доступ, если его не ограничить
	for _, rule := range s.KeyAccess {
		sid, rights, _ := strings.Cut(rule, " ")
		if sid == "S-1-3-4" && strings.HasPrefix(rights, "ReadPermissions") {
			limited = true
		} else if !slices.Contains(trusted, sid) && (sid != "S-1-5-20" || !strings.HasPrefix(rights, "Read")) {
			t.Errorf("the key is open to %s", rule)
		}
	}
	if !limited {
		t.Errorf("the key belongs to %s: %v", s.KeyOwner, s.KeyAccess)
	}
}

func TestWindowsReal(t *testing.T) {
	if os.Getenv("STEP_UI_REAL_WINDOWS") != "yes" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Skip("changes certificate stores, IIS and Remote Desktop: only for a disposable GitHub machine")
	}
	w := &realWin{winStand: newWinStand(t), roots: x509.NewCertPool()}
	root := w.ca
	w.roots.AddCert(root.cert)
	w.ca = intermediateOf(t, root)
	if err := os.WriteFile(w.h.intermediateCertPath(), []byte(w.ca.pem()), 0o600); err != nil {
		t.Fatal(err)
	}
	w.name = w.ps(t, `$ip = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
((@($ip.HostName, $ip.DomainName) | Where-Object { $_ }) -join '.').ToLowerInvariant()`)
	t.Logf("machine %s", w.name)

	page, err := os.ReadFile("../templates/windows.html")
	if err != nil {
		t.Fatal(err)
	}
	commands := regexp.MustCompile(`<code>(powershell\.exe [^\n]*?)</code>`).FindAllStringSubmatch(string(page), -1)
	if len(commands) != 2 {
		t.Fatalf("%d commands on the page", len(commands))
	}
	// Настоящее удалённое подключение, но к этой же машине. Домена нет, поэтому нужна учётная запись
	// с паролем: её создаёт сама проверка.
	t.Setenv("STEPCHECK", "Aa1!"+security.GenerateToken()[:32])
	login := "(New-Object Management.Automation.PSCredential stepcheck, (ConvertTo-SecureString $env:STEPCHECK -AsPlainText -Force))"
	remote := regexp.MustCompile(`-ComputerName .* -FilePath`).ReplaceAllLiteralString(commands[0][1], "-ComputerName $env:COMPUTERNAME -Credential "+login+" -FilePath")

	base := []string{"www.stepca.test", "127.0.0.1", "::1"}
	var secrets []string
	var last winState

	// Установка не должна мешать удалённому управлению машиной.
	reach := func(t *testing.T) string {
		return w.ps(t, `
foreach ($c in 'localhost', $env:COMPUTERNAME) { try { "$c $(Invoke-Command -ComputerName $c { 'reached' } -ErrorAction Stop)" } catch { "$c $($_.Exception.Message)" } }`)
	}
	if !t.Run("install", func(t *testing.T) {
		before := reach(t)
		code := w.list(t, base...)
		secrets = append(secrets, code.Secret)
		w.setup(t, code, commands[1][1])
		last = w.state(t)
		last.log(t)
		if after := reach(t); after != before || !strings.Contains(before, "reached") {
			t.Errorf("WinRM before: %s\nafter: %s", before, after)
		}
		w.healthy(t, last)
		for _, want := range []string{"Root " + thumbprint(root.cert.Raw), "CA " + thumbprint(w.ca.cert.Raw)} {
			if !slices.Contains(last.Stores, want) {
				t.Errorf("no certificate in the store: %s", want)
			}
		}
		if slices.Contains(last.Stores, "Root "+thumbprint(w.ca.cert.Raw)) {
			t.Error("the intermediate CA is among the roots")
		}
		if last.Task != "SYSTEM Ready" || last.TaskResult != 0x41303 { // ещё не запускалось
			t.Errorf("task %q, result %#x: it must not start together with the installer", last.Task, last.TaskResult)
		}

		client := http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: w.roots},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "tcp", "127.0.0.1:443")
			}}}
		if resp, err := client.Get("https://" + w.name + "/"); err != nil || resp.StatusCode != http.StatusOK {
			t.Errorf("site: %v %v", resp, err)
		}
	}) {
		t.FailNow() // остальному не на чем работать
	}

	t.Run("name taken by a user", func(t *testing.T) {
		// Обычный пользователь этой машины заранее занимает имя задания и открывает его для себя.
		w.ps(t, `
$password = ConvertTo-SecureString $env:STEPCHECK -AsPlainText -Force
foreach ($name in 'stepcheck', 'stepuser') { [void](New-LocalUser -Name $name -Password $password) }
Add-LocalGroupMember -SID S-1-5-32-544 -Member stepcheck
Add-LocalGroupMember -SID S-1-5-32-545 -Member stepuser
Unregister-ScheduledTask -TaskName 'Step-CA UI' -Confirm:$false`)
		w.asUser(t, `
$s = New-Object -ComObject Schedule.Service
try {
    $s.Connect()
    $task = $s.NewTask(0)
    $task.Actions.Create(0).Path = 'cmd.exe'
    $task.Principal.LogonType = 3
    [void]$s.GetFolder('\').RegisterTaskDefinition('Step-CA UI', $task, 2, $null, $null, 3, 'D:(A;;FA;;;WD)')
    "the name is taken: $($s.GetFolder('\').GetTask('Step-CA UI').GetSecurityDescriptor(5))"
} catch { "the name is not taken: $($_.Exception.Message)" }`)
	})

	t.Run("install over WinRM", func(t *testing.T) {
		code := w.list(t, base...)
		secrets = append(secrets, code.Secret)
		w.setup(t, code, remote)
		s := w.state(t)
		s.log(t)
		w.healthy(t, s)
		if s.Thumbprint == last.Thumbprint || !slices.Contains(s.Mine, last.Thumbprint) {
			t.Errorf("was %s, now %s, in the store %v", last.Thumbprint, s.Thumbprint, s.Mine)
		}
		last = s
	})

	t.Run("ordinary user", func(t *testing.T) {
		out := w.asUser(t, `
$s = New-Object -ComObject Schedule.Service
$s.Connect()
try { $s.GetFolder('\').GetTask('Step-CA UI').Enabled = $false; 'disable: DONE' } catch { "disable: $($_.Exception.Message)" }
try { $s.GetFolder('\').DeleteTask('Step-CA UI', 0); 'delete: DONE' } catch { "delete: $($_.Exception.Message)" }
try { [IO.File]::AppendAllText("$env:ProgramFiles\Step-CA UI\client.ps1", '#'); 'write: DONE' } catch { "write: $($_.Exception.Message)" }
try { [IO.File]::WriteAllText("$env:ProgramFiles\Step-CA UI\new.ps1", '#'); 'plant: DONE' } catch { "plant: $($_.Exception.Message)" }
try { [void][IO.File]::ReadAllBytes(`+psString(last.KeyFile)+`); 'key: DONE' } catch { "key: $($_.Exception.Message)" }`)
		for _, try := range []string{"disable: ", "delete: ", "write: ", "plant: ", "key: "} {
			if !strings.Contains(out, try) || strings.Contains(out, try+"DONE") {
				t.Errorf("an ordinary user, %s", try)
			}
		}
		w.healthy(t, w.state(t))
	})
	t.Run("event log", func(t *testing.T) {
		// Коды берём из файла: текст этой проверки Windows тоже запишет в журнал. Последний код передаём
		// обычным параметром: он обязан найтись, иначе искали не там.
		dir := t.TempDir()
		control := security.GenerateToken()
		for name, text := range map[string]string{"secrets.txt": strings.Join(append(secrets, control), " "), "control.txt": control, "control.ps1": "param($Secret)\n'done'"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out := w.ps(t, `
$dir = `+psString(dir)+`
foreach ($bytes in $false, $true) {
    $value = if ($bytes) { ,(Get-Content "$dir\control.txt" -Encoding Byte) } else { Get-Content "$dir\control.txt" }
    [void](Invoke-Command -ComputerName $env:COMPUTERNAME -FilePath "$dir\control.ps1" -ArgumentList (,$value))
}
$secrets = [IO.File]::ReadAllText("$dir\secrets.txt").Split(' ')
$control = $secrets.Count - 1
# Код могли записать и числами, причём не до конца: длинный список Windows обрывает.
$signs = foreach ($s in $secrets) { ,@($s.Substring(0, 24), (([Text.Encoding]::ASCII.GetBytes($s.Substring(0, 24)) | ForEach-Object { "$_" }) -join ', ')) }
$seen = @{}
function Find-Secret([string]$Where, [string]$Text) {
    for ($i = 0; $i -lt $signs.Count; $i++) {
        for ($k = 0; $k -lt 2; $k++) {
            if ($Text.Contains($signs[$i][$k])) { $seen["$Where $(if ($i -eq $control) { 'control' } else { 'SECRET' }) as $(('text', 'bytes')[$k])"] = 1 }
        }
    }
}
foreach ($log in 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell') {
    foreach ($e in Get-WinEvent -LogName $log) {
        $text = ''
        foreach ($p in $e.Properties) { $text += [string]$p.Value + ' ' }
        if ($text -like '*function Install-StepClient*') { $seen["$($e.Id) script"] = 1 }
        if ($text -like '*ParameterBinding(Get-Content)*step-ca-code.txt*') { $seen["$($e.Id) command"] = 1 }
        Find-Secret $e.Id $text
    }
}
$files = @(Get-ChildItem 'C:\Transcripts' -Recurse -File)
foreach ($f in $files) {
    $reader = New-Object IO.StreamReader([IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite, Delete'))
    $text = $reader.ReadToEnd()
    $reader.Close()
    if ($text -like '*wsmprovhost*' -and $text -like '*Secret*System.Security.SecureString*') { $seen['transcript protected'] = 1 }
    Find-Secret 'transcript' $text
}
"$(($seen.Keys | Sort-Object) -join '; '), transcripts: $($files.Count)"`)
		t.Log(out)
		for _, want := range []string{"4104 script", "4103 command", "transcript control as text", "transcript control as bytes"} {
			if !strings.Contains(out, want) {
				t.Errorf("no %q in the logs, the check proves nothing", want)
			}
		}
		if strings.Contains(out, "SECRET") {
			t.Error("the code is in the logs")
		}
	})
	t.Run("install during the daily check", func(t *testing.T) {
		code := w.list(t, base...)
		w.ps(t, "Start-ScheduledTask -TaskName 'Step-CA UI'")
		w.setup(t, code, commands[1][1])
		s := w.daily(t, "0")
		w.healthy(t, s)
		if s.Thumbprint == last.Thumbprint {
			t.Error("the certificate of the second installation is lost")
		}
		last = s
	})

	t.Run("daily check", func(t *testing.T) {
		s := w.daily(t, "0")
		w.healthy(t, s)
		if s.Thumbprint != last.Thumbprint {
			t.Error("renewed without a reason")
		}
	})

	t.Run("renewal as SYSTEM", func(t *testing.T) {
		w.list(t, append(base, "portal.stepca.test", "xn--80aswg.stepca.test")...)
		s := w.daily(t, "0")
		s.log(t)
		w.healthy(t, s)
		if s.Thumbprint == last.Thumbprint || !strings.Contains(s.Log, "Сертификат продлён") {
			t.Errorf("not renewed\n%s", s.Log)
		}
		last = s
	})

	// Сайт, имени которого в новом сертификате нет, остаётся с прежним, пока имя не вернут.
	sites := func(t *testing.T, prepare string, keep []string, port int, lost string, others ...string) {
		out := w.ps(t, `
Import-Module WebAdministration
[void](New-Item -ItemType Directory -Force C:\stepca-site)
`+prepare+`
foreach ($b in @(Get-WebBinding -Protocol https | Where-Object { $_.bindingInformation -ne '*:443:' })) { $b.AddSslCertificate(`+psString(last.Thumbprint)+`, 'My') }
Get-WebBinding -Protocol https | ForEach-Object { "$($_.bindingInformation)|$($_.sslFlags)|$($_.certificateHash)" }`)
		t.Log(out)
		for _, name := range append(others, lost) {
			if got, err := w.web(t, port, name); got != last.Thumbprint || err != nil {
				t.Errorf("before: https://%s:%d shows %s: %v", name, port, got, err)
			}
		}
		w.list(t, keep...)
		s := w.daily(t, "0")
		t.Logf("problem %q, bindings %v", s.Problem, s.Bindings)
		if s.Thumbprint == last.Thumbprint || !strings.Contains(s.Problem, "нет имён "+lost) || w.machine().LastError != s.Problem {
			t.Errorf("certificate %s, problem %q, on the page %q", s.Thumbprint, s.Problem, w.machine().LastError)
		}
		if len(others) > 0 && !strings.Contains(s.Problem, "на соседних с тем же портом") {
			t.Errorf("neighbours are not mentioned: %q", s.Problem)
		}
		for _, name := range append(others, lost) {
			if got, _ := w.web(t, port, name); got != last.Thumbprint {
				t.Errorf("https://%s:%d lost its certificate: %s", name, port, got)
			}
		}
		if got, err := w.web(t, 443, w.name); got != s.Thumbprint || err != nil {
			t.Errorf("the main site shows %s: %v", got, err)
		}
		w.list(t, append(base, "portal.stepca.test", "xn--80aswg.stepca.test")...)
		s = w.daily(t, "0")
		w.healthy(t, s)
		for _, name := range append(others, lost) {
			if got, err := w.web(t, port, name); got != s.Thumbprint || err != nil {
				t.Errorf("https://%s:%d is not moved: %s %v", name, port, got, err)
			}
		}
		last = s
	}
	t.Run("site with SNI", func(t *testing.T) {
		sites(t, `
[void](New-Website -Name Portal -Port 8081 -PhysicalPath C:\stepca-site)
New-WebBinding -Name Portal -Protocol https -Port 443 -IPAddress '*' -HostHeader portal.stepca.test -SslFlags 1`,
			append(base, "xn--80aswg.stepca.test"), 443, "portal.stepca.test")
	})
	t.Run("national name", func(t *testing.T) {
		sites(t, `
[void](New-Website -Name National -Port 8082 -PhysicalPath C:\stepca-site)
New-WebBinding -Name National -Protocol https -Port 443 -IPAddress '*' -HostHeader 'сайт.stepca.test' -SslFlags 1`,
			append(base, "portal.stepca.test"), 443, "xn--80aswg.stepca.test")
	})
	t.Run("sites on one port", func(t *testing.T) {
		sites(t, `
[void](New-Website -Name Shared -Port 8083 -PhysicalPath C:\stepca-site)
New-WebBinding -Name Shared -Protocol https -Port 8443 -IPAddress '*' -HostHeader portal.stepca.test
New-WebBinding -Name 'Default Web Site' -Protocol https -Port 8443 -IPAddress '*' -HostHeader www.stepca.test`,
			append(base, "xn--80aswg.stepca.test"), 8443, "portal.stepca.test", "www.stepca.test")
	})

	t.Run("purchased certificate", func(t *testing.T) {
		out := strings.Fields(w.ps(t, winClientFunctions+`
$name = `+psString(w.name)+`
$ca = New-SelfSignedCertificate -Subject 'CN=Bought CA' -CertStoreLocation Cert:\LocalMachine\My -KeyUsage CertSign -TextExtension '2.5.29.19={text}CA=true'
$bought = New-SelfSignedCertificate -DnsName $name -Signer $ca -CertStoreLocation Cert:\LocalMachine\My
$self = New-SelfSignedCertificate -DnsName $name -CertStoreLocation Cert:\LocalMachine\My
Import-Module WebAdministration
(Get-WebBinding -Name 'Default Web Site' -Protocol https -Port 443).AddSslCertificate($bought.Thumbprint, 'My')
Grant-StepKeyRead $bought
Grant-StepKeyRead $self
Set-CimInstance -InputObject (Get-StepRdpSetting) -Property @{ SSLCertificateSHA1Hash = $bought.Thumbprint }
"$($bought.Thumbprint) $($self.Thumbprint)"`))
		if len(out) != 2 {
			t.Fatal(out)
		}
		s := w.daily(t, "0")
		t.Logf("problem %q, bindings %v", s.Problem, s.Bindings)
		if strings.Count(s.Problem, "другого центра") != 2 || w.machine().LastError != s.Problem {
			t.Errorf("problem %q, on the page %q", s.Problem, w.machine().LastError)
		}
		if got, _ := w.web(t, 443, w.name); got != out[0] {
			t.Errorf("the purchased certificate of the site is replaced: %s", got)
		}
		if got, _ := w.desktop(t); got != out[0] {
			t.Errorf("the purchased certificate of remote desktop is replaced: %s", got)
		}
		// Самоподписанный никому не нужен: его меняем.
		w.ps(t, winClientFunctions+`
Import-Module WebAdministration
(Get-WebBinding -Name 'Default Web Site' -Protocol https -Port 443).AddSslCertificate(`+psString(out[1])+`, 'My')
Set-CimInstance -InputObject (Get-StepRdpSetting) -Property @{ SSLCertificateSHA1Hash = `+psString(out[1])+` }`)
		w.healthy(t, w.daily(t, "0"))
	})

	// Негодный сертификат: ключ потерян или закрыт от службы. Удалённый рабочий стол должен
	// продолжить работать.
	t.Run("remote desktop rollback", func(t *testing.T) {
		out := w.ps(t, winClientFunctions+`
function Grant-StepKeyRead {}
foreach ($mode in 'custom', 'default') {
    foreach ($kind in 'lost', 'denied') {
        $bad = New-SelfSignedCertificate -DnsName `+psString(w.name)+` -CertStoreLocation Cert:\LocalMachine\My
        $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($bad)
        $file = "$env:ProgramData\Microsoft\Crypto\Keys\$($key.Key.UniqueName)"
        $key.Dispose()
        $acl = [IO.File]::GetAccessControl($file, 'Access')
        $access = $acl.GetSecurityDescriptorSddlForm('Access')
        if ($kind -eq 'lost') { [IO.File]::Delete($file) }
        else {
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier 'S-1-5-20'), 'Read', 'Deny')))
            [IO.File]::SetAccessControl($file, $acl)
        }
        Set-CimInstance -InputObject (Get-StepRdpSetting) -Property @{ SSLCertificateSHA1Hash = `+psString(last.Thumbprint)+` }
        if ($mode -eq 'default') { Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name SSLCertificateSHA1Hash }
        $before = Get-StepRdpShown
        $text = 'accepted'
        try { [void](Set-StepRdp $bad @()) } catch { $text = $_.Exception.Message }
        try { $after = Get-StepRdpShown } catch { $after = $_.Exception.Message }
        $what = if ($after -eq $before) { 'kept' } elseif ($after -eq $bad.Thumbprint) { 'new' } else { "BROKEN $after" }
        "$mode $kind => $what, type $((Get-StepRdpSetting).SSLCertificateSHA1HashType), $text ($access)"
    }
    # Сертификат хороший, но служба будто бы не ответила: возвращать прежний должна настоящая команда.
    $shown = ${function:Get-StepRdpShown}
    $good = New-SelfSignedCertificate -DnsName `+psString(w.name)+` -CertStoreLocation Cert:\LocalMachine\My
    Set-CimInstance -InputObject (Get-StepRdpSetting) -Property @{ SSLCertificateSHA1Hash = `+psString(last.Thumbprint)+` }
    if ($mode -eq 'default') { Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name SSLCertificateSHA1Hash }
    $before = Get-StepRdpShown
    $script:calls = 0
    function Get-StepRdpShown { $script:calls++; if ($script:calls -eq 1) { return & $shown }; return '' }
    $text = 'accepted'
    try { [void](Set-StepRdp $good @()) } catch { $text = $_.Exception.Message }
    ${function:Get-StepRdpShown} = $shown
    "$mode silent => $(if ((Get-StepRdpShown) -eq $before) { 'kept' } else { 'BROKEN' }), type $((Get-StepRdpSetting).SSLCertificateSHA1HashType), $text"
}`)
		t.Log(out)
		for _, want := range []string{"custom lost => kept, type 3, служба не приняла сертификат", "default lost => kept, type 1, служба не приняла сертификат",
			"custom silent => kept, type 3, с новым сертификатом служба не ответила, возвращён прежний", "default silent => kept, type 1, с новым сертификатом служба не ответила, возвращён прежний"} {
			if !strings.Contains(out, want) {
				t.Errorf("no %q", want)
			}
		}
		if strings.Contains(out, "BROKEN") || strings.Contains(out, "kept, type 3, accepted") || strings.Contains(out, "kept, type 1, accepted") {
			t.Error("remote desktop does not work or the failure is not reported")
		}
		w.healthy(t, w.daily(t, "0"))
	})
	t.Run("expired certificate", func(t *testing.T) {
		w.ttl = 100 * time.Second
		w.list(t, append(base, "portal.stepca.test", "xn--80aswg.stepca.test", "short.stepca.test")...)
		short := w.daily(t, "0")
		expires := *w.machine().ExpiresAt
		if short.Thumbprint == last.Thumbprint || time.Until(expires) > w.ttl {
			t.Fatalf("no short certificate: %+v", short)
		}
		w.ttl = 0
		time.Sleep(time.Until(expires) + 2*time.Second)
		s := w.daily(t, "0")
		w.healthy(t, s)
		if slices.Contains(s.Mine, short.Thumbprint) || !slices.Contains(s.Mine, last.Thumbprint) {
			t.Errorf("expired %s, still valid %s, in the store %v", short.Thumbprint, last.Thumbprint, s.Mine)
		}
		if _, err := os.Stat(short.KeyFile); short.KeyFile == "" || !os.IsNotExist(err) {
			t.Errorf("the key of the expired certificate is not deleted: %q %v", short.KeyFile, err)
		}
		last = s
	})

	t.Run("disconnect", func(t *testing.T) {
		if text := w.asAdmin(w.h.WindowsBlock, w.machine().ID); !strings.HasPrefix(text, "ok: ") {
			t.Fatal(text)
		}
		if s := w.daily(t, "1"); !strings.Contains(s.Log, winDisabled) || s.Thumbprint != last.Thumbprint {
			t.Errorf("log\n%s", s.Log)
		}
	})
}

// intermediateOf выпускает промежуточный CA: у step-ca сертификаты подписывает он, а не корень.
func intermediateOf(t *testing.T, root *testCA) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(900 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, root.cert, &key.PublicKey, root.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || bytes.Equal(cert.Raw, root.cert.Raw) {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

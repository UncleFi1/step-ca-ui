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
	Thumbprint string   `json:"thumbprint"`
	Problem    string   `json:"problem"`
	Export     string   `json:"export"`
	KeyFile    string   `json:"keyFile"`
	KeyAccess  []string `json:"keyAccess"`
	Mine       []string `json:"mine"`
	Stores     []string `json:"stores"`
	Requests   int      `json:"requests"`
	Bindings   []string `json:"bindings"`
	RDP        string   `json:"rdp"`
	Task       string   `json:"task"`
	Writers    []string `json:"writers"`
	Log        string   `json:"log"`
}

func (s winState) log(t *testing.T) {
	t.Helper()
	t.Logf("problem %q, key %s %v, bindings %v, task %s, folder writers %v", s.Problem, s.KeyFile, s.KeyAccess, s.Bindings, s.Task, s.Writers)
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
@{
    thumbprint = $config.thumbprint; problem = [string]$config.problem
    export = [string]$key.Key.ExportPolicy; keyFile = $file.FullName
    keyAccess = @((Get-Acl -LiteralPath $file.FullName).GetAccessRules($true, $true, $sid) | ForEach-Object { "$($_.IdentityReference) $($_.FileSystemRights)" } | Sort-Object)
    mine = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.FriendlyName -eq 'Step-CA UI' } | ForEach-Object { $_.Thumbprint })
    stores = @('Root', 'CA' | ForEach-Object { $s = $_; Get-ChildItem "Cert:\LocalMachine\$s" | ForEach-Object { "$s $($_.Thumbprint)" } })
    requests = @(Get-ChildItem Cert:\LocalMachine\REQUEST -ErrorAction SilentlyContinue).Count
    bindings = @(Get-WebBinding -Protocol https | ForEach-Object { "$($_.bindingInformation)|$($_.sslFlags)|$($_.certificateHash)" })
    rdp = [string](Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'").SSLCertificateSHA1Hash
    task = "$($task.Principal.UserId) $($task.State)"
    writers = @((Get-Acl -LiteralPath $dir).GetAccessRules($true, $true, $sid) | Where-Object { $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band 0x50116) } | ForEach-Object { [string]$_.IdentityReference } | Sort-Object -Unique)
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
	got := w.ps(t, `
$start = (Get-Date).AddSeconds(-1)
Start-ScheduledTask -TaskName 'Step-CA UI'
for ($i = 0; $i -lt 400; $i++) {
    Start-Sleep -Milliseconds 500
    $info = Get-ScheduledTaskInfo -TaskName 'Step-CA UI'
    if ($info.LastRunTime -ge $start -and $info.LastTaskResult -ne 267009 -and (Get-ScheduledTask -TaskName 'Step-CA UI').State -ne 'Running') { break }
}
[string]$info.LastTaskResult`)
	s := w.state(t)
	if got != result {
		t.Fatalf("the task ended with %s, want %s\n%s", got, result, s.Log)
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
	// Система, администраторы и служба удалённых рабочих столов, больше никто.
	for _, rule := range s.KeyAccess {
		if sid, _, _ := strings.Cut(rule, " "); sid != "S-1-5-18" && sid != "S-1-5-32-544" && sid != "S-1-5-20" {
			t.Errorf("the key is open to %s", rule)
		}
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
	remote := regexp.MustCompile(`-ComputerName .* -FilePath`).ReplaceAllString(commands[0][1], "-ComputerName localhost -FilePath")

	base := []string{"www.stepca.test", "127.0.0.1", "::1"}
	var secrets []string
	var last winState

	if !t.Run("install", func(t *testing.T) {
		code := w.list(t, base...)
		secrets = append(secrets, code.Secret)
		w.setup(t, code, commands[1][1])
		last = w.state(t)
		last.log(t)
		w.healthy(t, last)
		for _, want := range []string{"Root " + thumbprint(root.cert.Raw), "CA " + thumbprint(w.ca.cert.Raw)} {
			if !slices.Contains(last.Stores, want) {
				t.Errorf("no certificate in the store: %s", want)
			}
		}
		if slices.Contains(last.Stores, "Root "+thumbprint(w.ca.cert.Raw)) {
			t.Error("the intermediate CA is among the roots")
		}
		if !strings.HasPrefix(last.Task, "SYSTEM ") {
			t.Errorf("task runs as %q", last.Task)
		}
		for _, sid := range last.Writers { // пользователи, «все», вошедшие, интерактивные
			if slices.Contains([]string{"S-1-5-32-545", "S-1-1-0", "S-1-5-11", "S-1-5-4"}, sid) {
				t.Errorf("%s can change the script that runs as SYSTEM", sid)
			}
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

	t.Run("install over WinRM", func(t *testing.T) {
		code := w.list(t, base...)
		secrets = append(secrets, code.Secret)
		w.setup(t, code, remote)
		s := w.state(t)
		w.healthy(t, s)
		if s.Thumbprint == last.Thumbprint || !slices.Contains(s.Mine, last.Thumbprint) {
			t.Errorf("was %s, now %s, in the store %v", last.Thumbprint, s.Thumbprint, s.Mine)
		}
		last = s
	})

	t.Run("event log", func(t *testing.T) {
		// Коды берём из файла: текст этой проверки Windows тоже запишет в журнал.
		file := filepath.Join(t.TempDir(), "secrets.txt")
		if err := os.WriteFile(file, []byte(strings.Join(secrets, " ")), 0o600); err != nil {
			t.Fatal(err)
		}
		out := w.ps(t, `
$secrets = [IO.File]::ReadAllText(`+psString(file)+`).Split(' ')
$seen = @{}
foreach ($log in 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell') {
    foreach ($e in Get-WinEvent -LogName $log) {
        $text = ''
        foreach ($p in $e.Properties) { $text += [string]$p.Value + ' ' }
        if ($text -like '*function Install-StepClient*') { $seen["$($e.Id) script"] = 1 }
        if ($text -like '*ParameterBinding(Get-Content)*step-ca-code.txt*') { $seen["$($e.Id) command"] = 1 }
        foreach ($s in $secrets) { if ($text -like "*$s*") { $seen["$($e.Id) SECRET"] = 1 } }
    }
}
($seen.Keys | Sort-Object) -join '; '`)
		t.Log(out)
		if !strings.Contains(out, "4104 script") || !strings.Contains(out, "4103 command") {
			t.Error("the log does not record scripts, the check proves nothing")
		}
		if strings.Contains(out, "SECRET") {
			t.Error("the code is in the event log")
		}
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

	// Ключ, который служба прочитать не может: удалённый рабочий стол должен продолжить работать.
	t.Run("remote desktop rollback", func(t *testing.T) {
		out := w.ps(t, winClientFunctions+`
function Grant-StepKeyRead {}
$ours = Get-StepCertificate `+psString(last.Thumbprint)+`
$bad = New-SelfSignedCertificate -DnsName `+psString(w.name)+` -CertStoreLocation Cert:\LocalMachine\My
try { [void](Set-StepRdp $bad @()); 'custom: NO ERROR' } catch { "custom: $($_.Exception.Message)" }
"custom kept: $((Get-StepRdpShown) -eq $ours.Thumbprint)"
Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name SSLCertificateSHA1Hash
$auto = Get-StepRdpShown
"default differs: $($auto -and $auto -ne $ours.Thumbprint)"
try { [void](Set-StepRdp $bad @()); 'default: NO ERROR' } catch { "default: $($_.Exception.Message)" }
"default kept: $((Get-StepRdpShown) -eq $auto), type $((Get-StepRdpSetting).SSLCertificateSHA1HashType)"`)
		t.Log(out)
		for _, want := range []string{"custom: с новым сертификатом служба не ответила, возвращён прежний", "custom kept: True", "default differs: True",
			"default: с новым сертификатом служба не ответила, возвращён прежний", "default kept: True"} {
			if !strings.Contains(out, want) {
				t.Errorf("no %q", want)
			}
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

# Step-CA UI {{.Version}}: установка сертификата на машину с Windows.
# Запускать от имени администратора. Действует до {{.Expires}}.
# Секрет приходит отдельно, из файла {{.CodeFile}}: текст скрипта Windows пишет в журнал событий.
param($Secret)
$ErrorActionPreference = 'Stop'
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    throw 'Политика этой машины (AppLocker или WDAC) не разрешает скриптам работать с сертификатами. Разрешите этот скрипт в политике'
}
if ($PSVersionTable.PSEdition -eq 'Core' -or $PSVersionTable.PSVersion -lt [version]'5.1') {
    throw 'Нужен Windows PowerShell 5.1: он есть в Windows 10, Windows Server 2016 и новее. PowerShell 7 не подходит'
}
if (-not $Secret -and $PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot '{{.CodeFile}}'))) {
    $Secret = Get-Content -LiteralPath (Join-Path $PSScriptRoot '{{.CodeFile}}') -TotalCount 1
}
# Команда со страницы передаёт код защищённой строкой: обычную Windows записала бы в журнал сеанса.
if ($Secret -is [Security.SecureString]) { $Secret = [Net.NetworkCredential]::new('', $Secret).Password.Trim() }
if ($Secret -notmatch '^([0-9a-f]{2}){16,}$') {
    throw 'Нет кода доступа. Распакуйте архив целиком: файл {{.CodeFile}} должен лежать рядом со скриптом. Для Invoke-Command возьмите готовую команду на странице «Машины с Windows»'
}
$StepClient = @'
{{.Client}}
'@
. ([scriptblock]::Create($StepClient))

function Assert-StepMachine {
    $user = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Запустите скрипт от имени администратора' }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Запустите обычный Windows PowerShell, а не версию (x86)' }
    if ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 2) {
        throw 'Это контроллер домена. Новый сертификат в его хранилище мог бы сменить сертификат LDAPS для всего домена, поэтому скрипт здесь не работает'
    }
    if ('AllSigned', 'Restricted' -contains [string](Get-ExecutionPolicy -Scope MachinePolicy)) {
        throw 'Групповая политика этой машины разрешает только подписанные скрипты, и ежедневное продление не запустится. Разрешите в ней локальные скрипты'
    }
}

function Get-StepMachineName {
    $ip = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    return ((@($ip.HostName, $ip.DomainName) | Where-Object { $_ }) -join '.').ToLowerInvariant()
}

# Файлы из этой папки выполняет система, поэтому менять их могут только она и администраторы. По
# умолчанию Windows дала бы полный доступ и тому, кто запустил скрипт: программа, открытая им без
# повышения прав, смогла бы подменить файл. OW — владелец файла, ему хватит чтения.
function New-StepFolder {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;OW)', 'Access, Owner, Group')
    [void][IO.Directory]::CreateDirectory($StepDir, $acl)   # новая папка защищена с самого начала
    [IO.Directory]::SetAccessControl($StepDir, $acl)        # а эта могла остаться от прошлого раза
}

function Register-StepTask {
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$StepDir\client.ps1`""
    # С завтрашнего дня: пропущенный сегодня запуск Windows начала бы сразу, вместе с этим скриптом.
    $trigger = New-ScheduledTaskTrigger -Daily -At (Get-Date '10:00').AddDays(1) -RandomDelay (New-TimeSpan -Hours 4)
    $system = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $options = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 30)
    [void](Register-ScheduledTask -TaskName $StepName -Description 'Проверяет и продлевает сертификат этой машины' `
        -Action $action -Trigger $trigger -Principal $system -Settings $options -Force)
    # Иначе менять задание мог бы и тот, кто запустил скрипт, и тот, кто создал такое же раньше.
    $service = New-Object -ComObject Schedule.Service
    $service.Connect()
    $service.GetFolder('\').GetTask($StepName).SetSecurityDescriptor('D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;OW)', 0)
}

# При повторной установке ежедневная проверка могла начаться прямо сейчас. Ждём её: вдвоём они
# испортили бы друг другу настройки.
function Wait-StepTask {
    for ($i = 0; $i -lt 90; $i++) {
        if ((Get-ScheduledTask -TaskName $StepName -ErrorAction SilentlyContinue).State -ne 'Running') { return }
        Start-Sleep -Seconds 2
    }
}

function Install-StepClient([string]$Secret) {
    $config = [pscustomobject]@{
        url = {{ps .URL}}; pin = {{ps .Pin}}; root = {{ps .Root}}
        machine = ''; serial = ''; thumbprint = ''; old = @(); problem = ''
    }
    $code = {{ps .Code}}

    Assert-StepMachine
    $name = Get-StepMachineName
    # Корень добавляем первым: сертификат прокси перед Step-CA UI мог выдать этот же CA.
    Add-StepCA (New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($config.root))) 'Root'

    # Подписывает кодом запрос, сам код по сети не уходит.
    $enroll = {
        param([string]$Csr)
        $nonce = Get-StepNonce $config
        $key = [byte[]]@(for ($i = 0; $i -lt $Secret.Length; $i += 2) { [Convert]::ToByte($Secret.Substring($i, 2), 16) })
        $hmac = [Security.Cryptography.HMACSHA256]::new($key)
        $mac = [BitConverter]::ToString($hmac.ComputeHash((Get-StepMessage 'enroll' @($name, $nonce, $Csr)))).Replace('-', '').ToLowerInvariant()
        return Invoke-StepApi $config 'enroll' @{ code = $code; name = $name; csr = $Csr; nonce = $nonce; mac = $mac }
    }
    $settings = & $enroll ''
    # Проверяем до выпуска: по одному коду машина получает сертификат только один раз.
    $late = $settings.now - [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ($late -gt 30 -or $late -lt -86400) {
        throw "Часы этой машины расходятся с сервером на $([Math]::Abs($late)) с. Сверьте время и запустите скрипт ещё раз"
    }

    $request = New-StepRequest $settings.names
    try {
        for ($try = 1; ; $try++) {
            try { $answer = & $enroll $request.Csr; break }
            catch { if ($try -ge 3) { throw }; Start-Sleep -Seconds (5 * $try) }
        }
        $cert = Install-StepCertificate $config $request $answer
    } catch {
        $problem = $_
        Remove-StepRequest $request
        throw $problem
    }

    Wait-StepTask
    New-StepFolder
    Set-Content -LiteralPath (Join-Path $StepDir 'client.ps1') -Encoding UTF8 -Value ($StepClient + @'

try { Update-StepCertificate } catch { Write-StepLog "Ошибка: $($_.Exception.Message)"; exit 1 }
'@)
    $config.machine = $answer.machine
    $config.serial = $answer.serial
    $config.thumbprint = $cert.Thumbprint
    $previous = Join-Path $StepDir 'config.json'
    if (Test-Path -LiteralPath $previous) {   # машину добавили в список заново
        try {
            $before = Get-Content -LiteralPath $previous -Raw -Encoding UTF8 | ConvertFrom-Json
            $config.old = @(@($before.old) + $before.thumbprint | Where-Object { $_ } | Select-Object -Last 100)
        } catch { }   # файл испорчен, новый его заменит
    }
    Save-StepConfig $config
    Register-StepTask   # раньше остального: если дальше что-то сорвётся, задание это повторит
    $config.problem = Set-StepServices $answer $cert $config.old
    Save-StepConfig $config
    [void](Send-StepReport $config $config.problem)

    Write-StepLog "Сертификат установлен, действует до $($cert.NotAfter.ToString('yyyy-MM-dd'))"
    "${name}: сертификат установлен, действует до $($cert.NotAfter.ToString('yyyy-MM-dd')), продлеваться будет сам"
    if ($config.problem) { Write-Warning "${name}: $($config.problem)" }
}

Install-StepClient $Secret

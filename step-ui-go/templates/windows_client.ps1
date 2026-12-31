# Step-CA UI: сертификат этой машины. Файл создан скриптом step-ca-windows.ps1.
# Раз в день его запускает планировщик заданий от имени системы.
$ErrorActionPreference = 'Stop'
$StepDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Step-CA UI'
$StepName = 'Step-CA UI'
$StepStore = 'LocalMachine'
$StepContext = 2   # хранилище компьютера
# Ключ доступен системе и администраторам, а на чтение ещё и службе удалённых рабочих столов.
# OW — владелец файла: без этой строки тот, кто запустил скрипт, мог бы вернуть себе доступ.
$StepKeyAccess = 'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;NS)(A;;RC;;;OW)'

# Журнал нужен людям. Если он не записался, работу из-за этого не останавливаем.
function Write-StepLog([string]$Text) {
    try {
        $file = Join-Path $StepDir 'log.txt'
        $lines = @()
        if (Test-Path -LiteralPath $file) { $lines = @(Get-Content -LiteralPath $file -Encoding UTF8 -Tail 499) }
        Set-Content -LiteralPath $file -Encoding UTF8 -Value ($lines + ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Text))
    } catch { }
}

# Сертификату интерфейса верим, если ему верит Windows или если он точно такой, как в скрипте.
# Без образца проверка пропускает любой сертификат. Она собрана без блока PowerShell: тот не
# работает в фоновых потоках .NET.
function New-StepTlsCheck([string]$Pin) {
    $x = [Linq.Expressions.Expression]
    $p = [Linq.Expressions.ParameterExpression[]]@(
        $x::Parameter([object]), $x::Parameter([Security.Cryptography.X509Certificates.X509Certificate]),
        $x::Parameter([Security.Cryptography.X509Certificates.X509Chain]), $x::Parameter([Net.Security.SslPolicyErrors]))
    $check = $x::Constant($true)
    if ($Pin) {
        $trusted = $x::Equal($x::Convert($p[3], [int]), $x::Constant(0))
        $raw = $x::Call($p[1], [Security.Cryptography.X509Certificates.X509Certificate].GetMethod('GetRawCertDataString', [type[]]@()))
        $check = $x::OrElse($trusted, $x::Equal($raw, $x::Constant($Pin, [string])))
    }
    return $x::Lambda([Net.Security.RemoteCertificateValidationCallback], $check, $p).Compile()
}

function Invoke-StepApi($Config, [string]$Action, $Body) {
    $protocol = [Net.ServicePointManager]::SecurityProtocol
    if ([int]$protocol -ne 0) { [Net.ServicePointManager]::SecurityProtocol = $protocol -bor [Net.SecurityProtocolType]::Tls12 }
    $request = [Net.HttpWebRequest]::Create("$($Config.url)/api/windows/$Action")
    $request.Method = 'POST'
    $request.ContentType = 'application/json; charset=utf-8'
    $request.Timeout = 180000
    $request.AllowAutoRedirect = $false
    $request.Proxy = $null
    if ($Config.pin) { $request.ServerCertificateValidationCallback = New-StepTlsCheck $Config.pin }
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $Body -Compress))
    $response = $null
    try {
        $request.ContentLength = $bytes.Length
        $stream = $request.GetRequestStream()
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Close()
        $response = $request.GetResponse()
    } catch {
        $problem = $_.Exception
        while ($problem -and $problem -isnot [Net.WebException]) { $problem = $problem.InnerException }
        if (-not $problem) { throw }
        $response = $problem.Response
        if (-not $response) { throw "Нет связи с $($Config.url): $($problem.Message)" }
    }
    try {
        $reader = New-Object IO.StreamReader($response.GetResponseStream(), [Text.Encoding]::UTF8)
        $text = $reader.ReadToEnd()
        $status = [int]$response.StatusCode
    } finally { $response.Close() }
    $answer = $null
    try { $answer = ConvertFrom-Json $text } catch { }
    if ($status -ne 200) {
        if ($answer -and $answer.error) { throw [string]$answer.error }
        throw "Step-CA UI ответил с кодом $status. Проверьте адрес $($Config.url)"
    }
    return $answer
}

function Get-StepNonce($Config) { return (Invoke-StepApi $Config 'nonce' @{}).nonce }

function Get-StepMessage([string]$Kind, [string[]]$Parts) {
    return [Text.Encoding]::UTF8.GetBytes("step-ca-ui/windows/$Kind/1`n" + ($Parts -join "`n"))
}

function Get-StepCertificate([string]$Thumbprint) {
    $store = New-Object Security.Cryptography.X509Certificates.X509Store('My', $StepStore)
    $store.Open('ReadOnly')
    try { return $store.Certificates | Where-Object { $_.Thumbprint -eq $Thumbprint } | Select-Object -First 1 } finally { $store.Close() }
}

# Запрос, подписанный ключом установленного сертификата.
function Invoke-StepSigned($Config, [string]$Kind, [string]$Data) {
    $cert = Get-StepCertificate $Config.thumbprint
    if (-not $cert) { throw 'Сертификат этой машины удалён из хранилища. Запустите новый скрипт из Step-CA UI' }
    $nonce = Get-StepNonce $Config
    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    if (-not $key) { throw 'Закрытый ключ сертификата недоступен. Запустите новый скрипт из Step-CA UI' }
    try {
        $sig = $key.SignData((Get-StepMessage $Kind @($Config.machine, $Config.serial, $nonce, $Data)),
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } finally { $key.Dispose() }
    return Invoke-StepApi $Config $Kind @{
        machine = $Config.machine; serial = $Config.serial; nonce = $nonce; data = $Data; sig = [Convert]::ToBase64String($sig)
    }
}

# Новый ключ и запрос на сертификат. Ключ создаётся здесь и машину не покидает.
function New-StepRequest([string[]]$Names) {
    $key = New-Object -ComObject X509Enrollment.CX509PrivateKey
    $key.ProviderName = 'Microsoft Software Key Storage Provider'
    $key.MachineContext = ($StepContext -eq 2)
    $key.Length = 2048
    $key.ExportPolicy = 0
    $key.Silent = $true
    if ($StepKeyAccess) { $key.SecurityDescriptor = $StepKeyAccess }
    $key.Create()
    try {
        $request = New-Object -ComObject X509Enrollment.CX509CertificateRequestPkcs10
        $request.InitializeFromPrivateKey($StepContext, $key, '')
        $request.SuppressDefaults = $true
        $hash = New-Object -ComObject X509Enrollment.CObjectId
        $hash.InitializeFromValue('2.16.840.1.101.3.4.2.1')   # SHA-256
        $request.HashAlgorithm = $hash
        $subject = New-Object -ComObject X509Enrollment.CX500DistinguishedName
        $subject.Encode("CN=$($Names[0])", 0)
        $request.Subject = $subject
        $list = New-Object -ComObject X509Enrollment.CAlternativeNames
        foreach ($name in $Names) {
            $item = New-Object -ComObject X509Enrollment.CAlternativeName
            $ip = $null
            if (($name -match '^\d+(\.\d+){3}$|:') -and [Net.IPAddress]::TryParse($name, [ref]$ip)) { $item.InitializeFromRawData(8, 1, [Convert]::ToBase64String($ip.GetAddressBytes())) }
            else { $item.InitializeFromString(3, $name) }
            $list.Add($item)
        }
        $san = New-Object -ComObject X509Enrollment.CX509ExtensionAlternativeNames
        $san.InitializeEncode($list)
        $request.X509Extensions.Add($san)
        $enrollment = New-Object -ComObject X509Enrollment.CX509Enrollment
        $enrollment.InitializeFromRequest($request)
        $enrollment.CertificateFriendlyName = $StepName
        $csr = $enrollment.CreateRequest(1) -replace '\s', ''
    } catch {
        $problem = $_
        try { $key.Delete() } catch { }
        throw $problem
    }
    return @{ Key = $key; Enrollment = $enrollment; Csr = $csr }
}

# Ставит выданный сертификат в хранилище. До этого проверяет, что он от нашего CA.
function Install-StepCertificate($Config, $Request, $Answer) {
    $leaf = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($Answer.cert))
    $middle = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($Answer.chain))
    $root = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($Config.root))
    if ($leaf.NotBefore -gt (Get-Date)) { throw "Часы этой машины отстают: сертификат начнёт действовать в $($leaf.NotBefore.ToString('HH:mm:ss')). Сверьте время" }
    $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = 'NoCheck'
    $chain.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
    [void]$chain.ChainPolicy.ExtraStore.Add($middle)
    [void]$chain.ChainPolicy.ExtraStore.Add($root)
    $ok = $chain.Build($leaf)
    if (-not $ok -or $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint -ne $root.Thumbprint) {
        throw 'Присланный сертификат выпущен не вашим CA, он не установлен'
    }
    Add-StepCA $middle 'CA'
    $Request.Enrollment.InstallResponse(4, $Answer.cert, 1, '')   # 4: корень может быть ещё не доверенным
    $cert = Get-StepCertificate $leaf.Thumbprint
    if (-not $cert -or -not $cert.HasPrivateKey) { throw 'Сертификат не связался со своим ключом' }
    return $cert
}

function Add-StepCA($Certificate, [string]$StoreName) {
    $store = New-Object Security.Cryptography.X509Certificates.X509Store($StoreName, $StepStore)
    $store.Open('ReadWrite')
    try { $store.Add($Certificate) } finally { $store.Close() }
}

# Удаляет запрос и ключ, которые не понадобились.
function Remove-StepRequest($Request) {
    if (-not $Request) { return }
    try {
        $store = New-Object Security.Cryptography.X509Certificates.X509Store('REQUEST', $StepStore)
        $store.Open('ReadWrite')
        try {
            $public = $Request.Key.ExportPublicKey().EncodedKey(1) -replace '\s', ''
            foreach ($c in @($store.Certificates)) {
                if ([Convert]::ToBase64String($c.GetPublicKey()) -eq $public) { $store.Remove($c) }
            }
        } finally { $store.Close() }
    } catch { }
    try { $Request.Key.Delete() } catch { }
}

# Имена и адреса, для которых выдан сертификат. Имена вида сайт.рф — в той же записи латиницей
# (xn--…), что и в списке машин.
function Get-StepNames($Certificate) {
    $names = @($Certificate.DnsNameList | ForEach-Object { $_.Punycode })
    $san = $Certificate.Extensions['2.5.29.17']
    if ($san) {
        $list = New-Object -ComObject X509Enrollment.CX509ExtensionAlternativeNames
        $list.InitializeDecode(1, [Convert]::ToBase64String($san.RawData))
        foreach ($item in $list.AlternativeNames) {
            if ($item.Type -eq 8) { $names += ([Net.IPAddress][Convert]::FromBase64String($item.RawData(1))).ToString() }
        }
    }
    return $names | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique
}

# Можно ли заменить сертификат, который сейчас стоит в службе. Действующий сертификат другого
# центра, например купленный, не трогаем: его поставили не зря. Сертификат нашего CA меняем,
# только если новый подходит ко всем его именам, иначе чей-то сайт перестанет открываться.
function Assert-StepReplaceable([string]$Current, $New, [string[]]$Old) {
    if (-not $Current -or $Current -eq $New.Thumbprint -or $Old -contains $Current) { return }
    $found = @(Get-ChildItem -Path "Cert:\$StepStore" -Recurse | Where-Object { $_.Thumbprint -eq $Current }) | Select-Object -First 1
    if (-not $found -or $found.NotAfter -lt (Get-Date) -or $found.Subject -eq $found.Issuer -or $found.FriendlyName -eq $StepName) { return }
    if ($found.Issuer -ne $New.Issuer) {
        throw "уже стоит действующий сертификат другого центра ($($found.Subject), до $($found.NotAfter.ToString('yyyy-MM-dd'))), он не заменён"
    }
    $names = @(Get-StepNames $New)
    $lost = @(Get-StepNames $found | Where-Object { $names -notcontains $_ })
    if (-not $lost) { return }
    $advice = 'Добавьте эти имена машине в списке'
    if ($lost -like '*[*]*') { $advice = 'Имя со звёздочкой в список не добавить. Если этот сертификат больше не нужен, выберите в службе сертификат «Step-CA UI» вручную, дальше он будет обновляться сам' }
    throw "уже стоит сертификат вашего CA с другими именами ($($lost -join ', ')), он не заменён. $advice"
}

# Подключается к удалённому рабочему столу этой же машины и возвращает отпечаток сертификата,
# который он показал. Пусто — служба выключена или работает без TLS.
function Get-StepRdpShown {
    $port = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
    $client = New-Object Net.Sockets.TcpClient
    try {
        $client.SendTimeout = 15000
        $client.ReceiveTimeout = 15000
        try { $client.Connect('127.0.0.1', $port) } catch { return '' }
        $stream = $client.GetStream()
        $hello = [byte[]](3, 0, 0, 19, 14, 224, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0)   # просим TLS
        $stream.Write($hello, 0, $hello.Length)
        $reply = New-Object byte[] 19
        for ($got = 0; $got -lt 19; $got += $n) {
            $n = $stream.Read($reply, $got, 19 - $got)
            if ($n -eq 0) { return '' }
        }
        if ($reply[11] -eq 3 -and $reply[15] -eq 3) { throw 'служба не смогла прочитать свой сертификат' }
        if ($reply[11] -ne 2) { return '' }
        $tls = New-Object Net.Security.SslStream($stream, $false, (New-StepTlsCheck))
        $tls.AuthenticateAsClient('localhost', $null, [Security.Authentication.SslProtocols]::Tls12, $false)
        return $tls.RemoteCertificate.GetCertHashString()
    } finally { $client.Close() }
}

function Get-StepRdpSetting {
    return Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'"
}

function Set-StepRdp($New, [string[]]$Old) {
    $rdp = Get-StepRdpSetting
    if (-not $rdp) { throw 'служба не найдена' }
    $before = $rdp.SSLCertificateSHA1Hash
    if ($before -ne $New.Thumbprint) {
        if ($rdp.SSLCertificateSHA1HashType -eq 2) { throw 'сертификат задан групповой политикой, он не заменён' }
        $custom = $rdp.SSLCertificateSHA1HashType -eq 3
        if ($custom) { Assert-StepReplaceable $before $New $Old }
        Grant-StepKeyRead $New
        $worked = $false
        try { $worked = [bool](Get-StepRdpShown) } catch { }
        try { Set-CimInstance -InputObject $rdp -Property @{ SSLCertificateSHA1Hash = $New.Thumbprint } }
        catch { throw "служба не приняла сертификат ($($_.Exception.Message.Trim()))" }
        if ($worked) {
            try {
                for ($try = 1; -not (Get-StepRdpShown); $try++) {
                    if ($try -ge 3) { throw 'сертификат не показан' }
                    Start-Sleep -Seconds 2
                }
            } catch {
                $problem = $_.Exception.Message
                if ($custom) { Set-CimInstance -InputObject (Get-StepRdpSetting) -Property @{ SSLCertificateSHA1Hash = $before } }
                else { Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name SSLCertificateSHA1Hash }
                throw "с новым сертификатом служба не ответила, возвращён прежний ($problem)"
            }
        }
    }
    $shown = Get-StepRdpShown
    if ($shown -and $shown -ne $New.Thumbprint) { throw 'сертификат задан, но служба пока показывает прежний. Перезагрузите машину, когда будет удобно' }
}

# Служба удалённых рабочих столов работает от имени NETWORK SERVICE и должна читать ключ.
function Grant-StepKeyRead($Certificate) {
    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    try { $file = Join-Path $env:ProgramData "Microsoft\Crypto\Keys\$($key.Key.UniqueName)" } finally { $key.Dispose() }
    $service = New-Object Security.Principal.SecurityIdentifier('S-1-5-20')
    $acl = [IO.File]::GetAccessControl($file, 'Access')
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.IdentityReference -eq $service -and $rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band 1)) { return }
    }
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($service, 'Read', 'Allow')))
    [IO.File]::SetAccessControl($file, $acl)
}

function Get-StepHost($Binding) {
    $name = $Binding.bindingInformation.Split(':')[-1]
    try { return (New-Object Globalization.IdnMapping).GetAscii($name) } catch { return $name }
}

# Без SNI сертификат принадлежит адресу и порту, один на все сайты, которые их делят.
function Get-StepEndpoint($Binding) {
    if ($Binding.sslFlags -band 1) { return $Binding.bindingInformation }
    return $Binding.bindingInformation -replace ':[^:]*$', ''
}

# Переводит на новый сертификат все сайты, где стоял прежний, даже если IIS у машины в списке уже
# не отмечен: иначе прежний истёк бы на работающем сайте. Сайт, имени которого в новом нет, до
# истечения остаётся с прежним.
function Move-StepIis([string[]]$Names, $New, [string[]]$Old) {
    if (-not $Old -or -not (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)) { return }
    if (-not (Get-Module -ListAvailable -Name WebAdministration)) { return }
    Import-Module WebAdministration
    $bindings = @(Get-WebBinding -Protocol https | Where-Object { $Old -contains $_.certificateHash })
    $lost = @()
    $kept = @()
    foreach ($binding in $bindings) {
        $name = Get-StepHost $binding
        if (-not $name -or $Names -contains $name) { continue }
        $current = Get-StepCertificate $binding.certificateHash
        if ($current -and $current.NotAfter -gt (Get-Date) -and @(Get-StepNames $current) -contains $name) {
            $lost += $name
            $kept += Get-StepEndpoint $binding
        }
    }
    foreach ($binding in $bindings) {
        if ($kept -notcontains (Get-StepEndpoint $binding)) { $binding.AddSslCertificate($New.Thumbprint, 'My') }
    }
    if (-not $lost) { return }
    $near = ''
    if (@($bindings | Where-Object { $kept -contains (Get-StepEndpoint $_) }).Count -gt $lost.Count) { $near = ' и на соседних с тем же портом' }
    throw "в новом сертификате нет имён $(@($lost | Select-Object -Unique) -join ', '), на этих сайтах$near остался прежний. Добавьте эти имена машине в списке"
}

# Включает HTTPS на сайте.
function Set-StepIis([string]$Site, [string[]]$Names, $New, [string[]]$Old) {
    if (-not (Get-Module -ListAvailable -Name WebAdministration)) { throw 'на этой машине нет IIS' }
    Import-Module WebAdministration
    if (-not (Get-Website | Where-Object { $_.Name -eq $Site })) { throw "сайта «$Site» нет" }
    if (-not (Get-WebBinding -Name $Site -Protocol https)) {
        # Две одинаковые привязки IIS сохранит, но один из сайтов после этого остановит.
        if (Get-WebBinding -Protocol https | Where-Object { '*:443:', '0.0.0.0:443:' -contains $_.bindingInformation }) {
            throw "порт 443 занят другим сайтом. Создайте на сайте «$Site» привязку HTTPS с именем узла, сертификат в неё поставит ежедневное задание"
        }
        $other = Get-NetTCPConnection -State Listen -LocalPort 443 -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -ne 4 } | Select-Object -First 1
        if ($other) { throw "порт 443 занят другой программой ($((Get-Process -Id $other.OwningProcess -ErrorAction SilentlyContinue).ProcessName))" }
        # Сертификат порта общий для всех сайтов на нём, поэтому сначала смотрим, что там стоит.
        $port = Get-ChildItem IIS:\SslBindings | Where-Object { $_.Port -eq 443 -and -not $_.Host -and "$($_.IPAddress)" -eq '0.0.0.0' } | Select-Object -First 1
        if ($port) { Assert-StepReplaceable $port.Thumbprint $New $Old }
        New-WebBinding -Name $Site -Protocol https -Port 443 -IPAddress '*'
    }
    $done = $false
    $skipped = @()
    foreach ($binding in @(Get-WebBinding -Name $Site -Protocol https)) {
        $name = Get-StepHost $binding
        if ($binding.certificateHash -eq $New.Thumbprint -or ($binding.sslFlags -band 2)) { $done = $true; continue }
        if ($binding.certificateHash -and $Old -contains $binding.certificateHash) { $done = $true; continue }   # о нём уже сообщила Move-StepIis
        if ($name -and $Names -notcontains $name) { $skipped += $name; continue }   # этого имени нет в сертификате
        Assert-StepReplaceable $binding.certificateHash $New $Old
        $binding.AddSslCertificate($New.Thumbprint, 'My')
        $done = $true
    }
    if ($done) { return }
    $advice = 'Добавьте их машине в списке'
    if ($skipped -like '*[*]*') { $advice = 'Имя со звёздочкой в список не добавить: создайте на сайте привязку HTTPS с обычным именем' }
    throw "у сайта «$Site» другие имена ($($skipped -join ', ')). $advice"
}

# Подставляет сертификат в службы. Возвращает текст ошибок: сам сертификат при этом установлен.
function Set-StepServices($Settings, $New, [string[]]$Old) {
    $problems = @()
    $rdp = $Settings.rdp
    if (-not $rdp -and $Old) { try { $rdp = $Old -contains (Get-StepRdpSetting).SSLCertificateSHA1Hash } catch { } }   # там стоит прежний
    if ($rdp) { try { [void](Set-StepRdp $New $Old) } catch { $problems += "Удалённый рабочий стол: $($_.Exception.Message)" } }
    try { [void](Move-StepIis $Settings.names $New $Old) } catch { $problems += "IIS: $($_.Exception.Message)" }
    if ($Settings.iisSite) { try { [void](Set-StepIis $Settings.iisSite $Settings.names $New $Old) } catch { $problems += "IIS: $($_.Exception.Message)" } }
    return ($problems -join '. ')
}

# Пишет рядом и подменяет файл целиком: если питание пропадёт посреди записи, останется прежний.
function Save-StepConfig($Config) {
    $file = Join-Path $StepDir 'config.json'
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $Config))
    $stream = [IO.File]::Create("$file.new")
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    for ($try = 1; ; $try++) {   # антивирус ненадолго открывает только что записанные файлы
        try {
            if (Test-Path -LiteralPath $file) { [IO.File]::Replace("$file.new", $file, [NullString]::Value) }
            else { [IO.File]::Move("$file.new", $file) }
            return
        } catch { if ($try -ge 40) { throw }; Start-Sleep -Milliseconds 250 }
    }
}

function Send-StepReport($Config, [string]$Problem) {
    $os = Get-CimInstance Win32_OperatingSystem
    return Invoke-StepSigned $Config 'report' (ConvertTo-Json @{ os = "$($os.Caption) ($($os.Version))"; error = $Problem } -Compress)
}

# Просроченные сертификаты этого клиента больше не нужны. Чужие не трогаем.
function Remove-StepExpired([string]$Current) {
    foreach ($c in @(Get-ChildItem "Cert:\$StepStore\My")) {
        if ($c.FriendlyName -eq $StepName -and $c.Thumbprint -ne $Current -and $c.NotAfter -lt (Get-Date)) {
            Remove-Item -LiteralPath $c.PSPath -DeleteKey
        }
    }
}

# Ежедневная проверка: отчитаться, продлить, если пора, и убедиться, что службы на месте.
function Update-StepCertificate {
    $config = Get-Content -LiteralPath (Join-Path $StepDir 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $orders = Send-StepReport $config $config.problem
    $old = @($config.old | Where-Object { $_ })
    $problems = @()
    $cert = $null
    if ($orders.renew) {
        $request = $null
        try {
            $request = New-StepRequest $orders.names
            $answer = Invoke-StepSigned $config 'renew' $request.Csr
            $cert = Install-StepCertificate $config $request $answer
        } catch {
            # Прежний сертификат ещё работает. О неудаче сообщаем, пока он не истёк.
            $problems += "Сертификат не продлён: $($_.Exception.Message)"
            Remove-StepRequest $request
        }
    }
    if ($cert) {
        $old = @($old + $config.thumbprint | Select-Object -Last 100)   # на каком-то сайте прежний мог остаться
        $config.thumbprint = $cert.Thumbprint
        $config.serial = $answer.serial
        $config.old = $old
        Save-StepConfig $config
        Write-StepLog "Сертификат продлён до $($cert.NotAfter.ToString('yyyy-MM-dd'))"
    }
    $problems += Set-StepServices $orders (Get-StepCertificate $config.thumbprint) $old
    $problem = @($problems | Where-Object { $_ }) -join '. '
    if ($cert -or $problem -ne [string]$config.problem) {
        $config.problem = $problem
        Save-StepConfig $config
        [void](Send-StepReport $config $problem)
    }
    if ($problem) { Write-StepLog $problem }
    Remove-StepExpired $config.thumbprint
}

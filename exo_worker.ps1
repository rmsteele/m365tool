<#
m365tool Exchange Online helper for message lookups. READ-ONLY: only the Get- cmdlets listed below can run.
Signs in once (app-only, certificate), prints "@@READY", then answers one JSON request per stdin line with one
"@@RESULT {json}" line. Used by mailtrace.py; stops when stdin closes.

Requests: {"cmd":"trace", "start":ISO, "end":ISO, "sender":..., "recipient":..., "subject":..., "status":..., "messageId":..., "max":N}
          {"cmd":"detail", "traceId":..., "recipient":...}
          {"cmd":"quarantine", "messageId":...}
#>
param(
    [Parameter(Mandatory)] [string] $AppId,
    [Parameter(Mandatory)] [string] $Organization,
    [Parameter(Mandatory)] [string] $CertFile,
    [Parameter(Mandatory)] [string] $KeyFile
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

function Connect-M365tool {
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($CertFile, $KeyFile)
    Connect-ExchangeOnline -AppId $AppId -Organization $Organization -Certificate $cert -ShowBanner:$false `
        -SkipLoadingFormatData -CommandName Get-MessageTraceV2, Get-MessageTraceDetailV2, Get-QuarantineMessage | Out-Null
}

function ConvertTo-Row($o) {
    $h = [ordered]@{}
    foreach ($p in $o.PSObject.Properties) {
        $v = $p.Value
        if ($null -eq $v) { $h[$p.Name] = $null }
        elseif ($v -is [datetime]) { $h[$p.Name] = $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
        elseif ($v -is [string] -or $v -is [bool] -or $v -is [int] -or $v -is [long] -or $v -is [double]) { $h[$p.Name] = $v }
        elseif ($v -is [System.Collections.IEnumerable]) { $h[$p.Name] = @($v | ForEach-Object { "$_" }) }
        else { $h[$p.Name] = "$v" }
    }
    $h
}

function Invoke-Request($r) {
    switch ($r.cmd) {
        'trace' {
            $a = @{ StartDate = [datetime]::Parse($r.start).ToUniversalTime(); EndDate = [datetime]::Parse($r.end).ToUniversalTime(); ResultSize = 5000 }
            if ($r.sender) { $a.SenderAddress = $r.sender }
            if ($r.recipient) { $a.RecipientAddress = $r.recipient }
            if ($r.subject) { $a.Subject = $r.subject; $a.SubjectFilterType = 'Contains' }
            if ($r.status) { $a.Status = $r.status }
            if ($r.messageId) { $a.MessageId = $r.messageId }
            $max = if ($r.max) { [int]$r.max } else { 20000 }
            $rows = @(); $page = 0
            while ($true) {
                $batch = @(Get-MessageTraceV2 @a)
                $rows += $batch; $page++
                if ($batch.Count -lt 5000 -or $rows.Count -ge $max -or $page -ge 20) { break }
                $last = $batch[-1]
                $a.EndDate = $last.Received.ToUniversalTime(); $a.StartingRecipientAddress = $last.RecipientAddress
            }
            return @{ rows = @($rows | ForEach-Object { ConvertTo-Row $_ }); truncated = ($rows.Count -ge $max) }
        }
        'detail' {
            return @{ rows = @(Get-MessageTraceDetailV2 -MessageTraceId $r.traceId -RecipientAddress $r.recipient | ForEach-Object { ConvertTo-Row $_ }) }
        }
        'quarantine' {
            return @{ rows = @(Get-QuarantineMessage -MessageId $r.messageId | ForEach-Object { ConvertTo-Row $_ }) }
        }
        default { throw "unknown command" }
    }
}

Import-Module ExchangeOnlineManagement
Connect-M365tool
[Console]::Out.WriteLine('@@READY')
[Console]::Out.Flush()
while ($null -ne ($line = [Console]::In.ReadLine())) {
    if (-not $line.Trim()) { continue }
    try {
        $req = $line | ConvertFrom-Json
        try { $res = Invoke-Request $req }
        catch {
            if ("$($_.Exception.Message)" -match 'nauthori|token|expired|session') { Connect-M365tool; $res = Invoke-Request $req } else { throw }
        }
        $out = @{ ok = $true } + $res
    } catch {
        $out = @{ ok = $false; error = "$($_.Exception.Message)" }
    }
    [Console]::Out.WriteLine('@@RESULT ' + ($out | ConvertTo-Json -Depth 6 -Compress))
    [Console]::Out.Flush()
}
Disconnect-ExchangeOnline -Confirm:$false | Out-Null

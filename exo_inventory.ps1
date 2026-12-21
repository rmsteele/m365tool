<#
m365tool Exchange Online inventory. READ-ONLY: only Get- cmdlets are called.
Signs in app-only with the m365tool certificate (no secret) and writes one JSON document to stdout:
  mailboxes (forwarding settings), inbox rules per mailbox (hidden ones included and marked),
  mail flow (transport) rules, outbound auto-forwarding policy, remote domain auto-forward setting, connectors,
  connection filter allow list and accepted domains.
Run by exo.py; needs Exchange.ManageAsApp plus the m365tool read-only Exchange roles (see README).
#>
param(
    [Parameter(Mandatory)] [string] $AppId,
    [Parameter(Mandatory)] [string] $Organization,
    [Parameter(Mandatory)] [string] $CertFile,
    [Parameter(Mandatory)] [string] $KeyFile
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$out = [ordered]@{ ok = $true; errors = @(); taken = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($CertFile, $KeyFile)
Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline -AppId $AppId -Organization $Organization -Certificate $cert -ShowBanner:$false -SkipLoadingFormatData | Out-Null

function Safe([scriptblock] $b, [string] $what) {
    try { & $b } catch { $script:out.errors += "$($what): $($_.Exception.Message)"; $null }
}
function Txt($v) { if ($null -eq $v) { $null } elseif ($v -is [System.Collections.IEnumerable] -and $v -isnot [string]) { @($v | ForEach-Object { "$_" }) } else { "$v" } }

$mbx = Safe { Get-EXOMailbox -ResultSize Unlimited -Properties ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward, RecipientTypeDetails, PrimarySmtpAddress, UserPrincipalName, ExternalDirectoryObjectId } 'Get-EXOMailbox'
$out.mailboxes = @($mbx | ForEach-Object {
    [ordered]@{ upn = "$($_.UserPrincipalName)"; smtp = "$($_.PrimarySmtpAddress)"; type = "$($_.RecipientTypeDetails)"
                id = "$($_.ExternalDirectoryObjectId)"; forwarding_smtp = Txt $_.ForwardingSmtpAddress
                forwarding_address = Txt $_.ForwardingAddress; deliver_and_forward = [bool]$_.DeliverToMailboxAndForward }
})

$fields = 'Name','Identity','RuleIdentity','Enabled','Priority','Description','From','FromAddressContainsWords','SentTo',
          'SubjectContainsWords','BodyContainsWords','SubjectOrBodyContainsWords','HeaderContainsWords','ForwardTo',
          'ForwardAsAttachmentTo','RedirectTo','SendTextMessageNotificationTo','MoveToFolder','CopyToFolder','DeleteMessage',
          'SoftDeleteMessage','MarkAsRead','MarkImportance','StopProcessingRules','SupportedByTask','InError','ErrorType','IsValid'
$out.inbox_rules = @()
foreach ($m in $mbx) {
    $id = "$($m.ExternalDirectoryObjectId)"; if (-not $id) { $id = "$($m.PrimarySmtpAddress)" }
    $all = Safe { @(Get-InboxRule -Mailbox $id -IncludeHidden -WarningAction SilentlyContinue) } "Get-InboxRule $($m.PrimarySmtpAddress)"
    if ($null -eq $all) { continue }
    $shown = Safe { @(Get-InboxRule -Mailbox $id -WarningAction SilentlyContinue | ForEach-Object { "$($_.RuleIdentity)" }) } "Get-InboxRule visible $($m.PrimarySmtpAddress)"
    foreach ($r in $all) {
        $o = [ordered]@{ mailbox = "$($m.PrimarySmtpAddress)"; hidden = ($null -ne $shown -and ($shown -notcontains "$($r.RuleIdentity)")) }
        foreach ($f in $fields) { $o[$f] = Txt $r.$f }
        $out.inbox_rules += $o
    }
}

$tr = Safe { Get-TransportRule -ResultSize Unlimited } 'Get-TransportRule'
$out.transport_rules = @($tr | ForEach-Object {
    [ordered]@{ Name = "$($_.Name)"; State = "$($_.State)"; Mode = "$($_.Mode)"; Priority = "$($_.Priority)"
                Description = "$($_.Description)"; RedirectMessageTo = Txt $_.RedirectMessageTo; BlindCopyTo = Txt $_.BlindCopyTo
                AddToRecipients = Txt $_.AddToRecipients; CopyTo = Txt $_.CopyTo; WhenChanged = "$($_.WhenChanged)"
                RouteMessageOutboundConnector = "$($_.RouteMessageOutboundConnector)"; SetSCL = Txt $_.SetSCL
                SenderIpRanges = Txt $_.SenderIpRanges; ExceptIfSenderIpRanges = Txt $_.ExceptIfSenderIpRanges
                RecipientDomainIs = Txt $_.RecipientDomainIs; SenderDomainIs = Txt $_.SenderDomainIs
                SentToScope = "$($_.SentToScope)"; FromScope = "$($_.FromScope)"; StopRuleProcessing = [bool]$_.StopRuleProcessing }
})
$out.outbound_policies = @(Safe { Get-HostedOutboundSpamFilterPolicy } 'Get-HostedOutboundSpamFilterPolicy' | ForEach-Object {
    [ordered]@{ Name = "$($_.Name)"; AutoForwardingMode = "$($_.AutoForwardingMode)"; IsDefault = [bool]$_.IsDefault } })
$out.remote_domains = @(Safe { Get-RemoteDomain } 'Get-RemoteDomain' | ForEach-Object {
    [ordered]@{ Name = "$($_.Name)"; DomainName = "$($_.DomainName)"; AutoForwardEnabled = [bool]$_.AutoForwardEnabled } })

# Mail routing: connectors, connection filter allow list and accepted domains (for the email gateway coverage check)
$inFields = 'Name','Enabled','ConnectorType','Comment','SenderIPAddresses','SenderDomains','TlsSenderCertificateName',
            'RequireTls','RestrictDomainsToIPAddresses','RestrictDomainsToCertificate','TreatMessagesAsInternal',
            'EFTestMode','EFSkipLastIP','EFSkipIPs','EFUsers','WhenChanged'
$out.inbound_connectors = @(Safe { Get-InboundConnector } 'Get-InboundConnector' | ForEach-Object {
    $c = $_; $o = [ordered]@{}; foreach ($f in $inFields) { $o[$f] = Txt $c.$f }; $o })
$outFields = 'Name','Enabled','ConnectorType','Comment','SmartHosts','UseMXRecord','RecipientDomains','IsTransportRuleScoped',
             'AllAcceptedDomains','TlsSettings','WhenChanged'
$out.outbound_connectors = @(Safe { Get-OutboundConnector } 'Get-OutboundConnector' | ForEach-Object {
    $c = $_; $o = [ordered]@{}; foreach ($f in $outFields) { $o[$f] = Txt $c.$f }; $o })
$out.connection_filter = @(Safe { Get-HostedConnectionFilterPolicy } 'Get-HostedConnectionFilterPolicy' | ForEach-Object {
    [ordered]@{ Name = "$($_.Name)"; IPAllowList = Txt $_.IPAllowList; EnableSafeList = [bool]$_.EnableSafeList } })
$out.accepted_domains = @(Safe { Get-AcceptedDomain } 'Get-AcceptedDomain' | ForEach-Object {
    [ordered]@{ DomainName = "$($_.DomainName)"; DomainType = "$($_.DomainType)"; Default = [bool]$_.Default
                InitialDomain = [bool]$_.InitialDomain; IsCoexistenceDomain = [bool]$_.IsCoexistenceDomain } })

Disconnect-ExchangeOnline -Confirm:$false | Out-Null
if ($out.errors.Count -and -not $out.mailboxes.Count) { $out.ok = $false }
$out | ConvertTo-Json -Depth 6 -Compress

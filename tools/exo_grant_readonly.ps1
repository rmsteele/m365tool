<#
One-time, per tenant: give the m365tool app READ-ONLY Exchange Online access for the mail rule inventory.
Run by a tenant admin. It signs in with a device code (open https://microsoft.com/devicelogin and enter the code).
If the tenant blocks device codes (error 53003, "Block device code flow"), leave that policy on: copy this file to a
Windows PC that has the ExchangeOnlineManagement module and add -Browser for a normal browser sign-in.

What it creates in Exchange Online (nothing else changes):
  1. An Exchange service principal for the m365tool app (points at the app's existing enterprise application).
  2. A custom role "m365tool Inbox Rule Reader": a copy of "Mail Recipients" cut down to the single cmdlet Get-InboxRule.
     (Microsoft's view-only roles do not include Get-InboxRule.)
  3. Role assignments to the app: that role, plus the built-in "View-Only Recipients" and "View-Only Configuration".
The app can then read mailboxes, inbox rules (hidden ones too), mail flow rules and forwarding policies. It cannot change
anything. Before this works the app also needs the API permission Office 365 Exchange Online > Exchange.ManageAsApp
(application) with admin consent.

To undo: Remove-ManagementRoleAssignment for the three assignments, Remove-ManagementRole "m365tool Inbox Rule Reader",
Remove-ServicePrincipal -Identity <ObjectId>.

  pwsh ./exo_grant_readonly.ps1 -AppId <client id> -ServicePrincipalId <enterprise app object id> -Organization <x.onmicrosoft.com>
      [-Browser] [-Admin <admin sign-in name>]
#>
param(
    [Parameter(Mandatory)] [string] $AppId,
    [Parameter(Mandatory)] [string] $ServicePrincipalId,
    [Parameter(Mandatory)] [string] $Organization,
    [switch] $Browser,
    [string] $Admin
)
$ErrorActionPreference = 'Stop'
$RoleName = 'm365tool Inbox Rule Reader'
Import-Module ExchangeOnlineManagement
Write-Host "Sign in as an Exchange or Global administrator of $Organization." -ForegroundColor Cyan
if ($Browser) {
    $signin = @{ DisableWAM = $true; ShowBanner = $false }   # the web browser, not the account signed in to Windows
    if ($Admin) { $signin.UserPrincipalName = $Admin }
    Connect-ExchangeOnline @signin
} else {
    Connect-ExchangeOnline -Device -Organization $Organization -ShowBanner:$false
}
# Stop before changing anything if the sign-in landed in another tenant.
$domains = @(Get-AcceptedDomain | ForEach-Object { "$($_.DomainName)" })
if ($domains -notcontains $Organization) {
    Disconnect-ExchangeOnline -Confirm:$false
    throw "Signed in to the wrong tenant ($($domains -join ', ')). Nothing was changed. Sign in as an admin of $Organization."
}
Write-Host "Signed in to $Organization."

if (-not (Get-ServicePrincipal -Identity $ServicePrincipalId -ErrorAction SilentlyContinue)) {
    New-ServicePrincipal -AppId $AppId -ObjectId $ServicePrincipalId -DisplayName 'm365tool (read-only)' | Out-Null
    Write-Host 'Created the Exchange service principal.'
} else { Write-Host 'Exchange service principal already exists.' }

if (-not (Get-ManagementRole -Identity $RoleName -ErrorAction SilentlyContinue)) {
    New-ManagementRole -Name $RoleName -Parent 'Mail Recipients' -Description 'm365tool: read inbox rules only' | Out-Null
    Write-Host "Created role '$RoleName'; trimming it to Get-InboxRule (this takes a few minutes)..."
}
$extra = @(Get-ManagementRoleEntry "$RoleName\*" | Where-Object { $_.Name -ne 'Get-InboxRule' })
$i = 0
foreach ($e in $extra) {
    $i++
    Write-Progress -Activity "Trimming $RoleName" -Status $e.Name -PercentComplete (100 * $i / [math]::Max(1, $extra.Count))
    Remove-ManagementRoleEntry -Identity "$RoleName\$($e.Name)" -Confirm:$false
}
Write-Progress -Activity "Trimming $RoleName" -Completed
$left = @(Get-ManagementRoleEntry "$RoleName\*" | ForEach-Object Name)
if ($left.Count -ne 1 -or $left[0] -ne 'Get-InboxRule') { throw "Role still has: $($left -join ', ')" }
Write-Host "Role '$RoleName' now allows only: Get-InboxRule"

$have = @(Get-ManagementRoleAssignment -RoleAssignee $ServicePrincipalId -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Role)" })
foreach ($r in @($RoleName, 'View-Only Recipients', 'View-Only Configuration')) {
    if ($have -contains $r) { Write-Host "Already assigned: $r"; continue }
    New-ManagementRoleAssignment -App $ServicePrincipalId -Role $r | Out-Null
    Write-Host "Assigned: $r"
}
Write-Host ''
Write-Host 'Assignments for the m365tool app now:' -ForegroundColor Cyan
Get-ManagementRoleAssignment -RoleAssignee $ServicePrincipalId | Format-Table Role, RoleAssigneeName, Enabled -AutoSize
Disconnect-ExchangeOnline -Confirm:$false
Write-Host 'Done. Exchange can take up to an hour to apply new role assignments.' -ForegroundColor Green

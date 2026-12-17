# Local fakes only. No NetSecurity cmdlets are loaded or invoked.
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Management,Microsoft.PowerShell.Utility
$PSModuleAutoLoadingPreference = 'None'
$root = Split-Path $PSScriptRoot
function Read-TestScript($file) {
    $text = [IO.File]::ReadAllText((Join-Path $root "scripts\$file"))
    [scriptblock]::Create(($text -replace 'exit \d+', 'return'))
}
$setRule = Read-TestScript 'fw_set.ps1'
$setProfile = Read-TestScript 'fw_enable_profiles.ps1'
$query = Read-TestScript 'fw_query.ps1'
$mock = @{ rules = @(); removed = 0; deny = $false; names = @(); missing = $false }
function Get-NetFirewallRule($PolicyStore) {
    if ($mock.readFailed) { throw 'read failed' }
    $mock.rules
}
function Get-NetFirewallApplicationFilter {
    process { [pscustomobject]@{ Program=$_.Program } }
}
function Set-NetFirewallRule($InputObject,$Profile,$Enabled) { $InputObject.Enabled=$Enabled }
function Remove-NetFirewallRule($InputObject) {
    if ($mock.deny) { throw 'delete failed' }
    $mock.removed++
    $mock.rules = @($mock.rules | Where-Object { $_ -ne $InputObject })
}
function New-NetFirewallRule($DisplayName,$Group,$Direction,$Action,$Program,$Enabled,$Description,$Profile) {
    $mock.rules += [pscustomobject]@{ DisplayName=$DisplayName; Group=$Group; Direction=$Direction; Action=$Action; Program=$Program; Enabled=$Enabled }
}
function Set-NetFirewallProfile([string[]]$Name, $Enabled) { $mock.names=$Name }
function Get-NetFirewallProfile($PolicyStore) {
    if ($mock.missing) { return }
    foreach ($n in $mock.names) { [pscustomobject]@{Name=$n;Enabled='True'} }
}
function Assert-Result($ok,$name) {
    if (!$ok) { throw "FAIL $name" }
    Write-Output "PASS $name"
}
$id = 'NetGate::0123456789abcdef'
$file = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
New-NetFirewallRule $id 'Other' 'Outbound' 'Block' $file 'True'
Assert-Result ((& $setRule $id $file block) -eq 'OK' -and $mock.rules.Count -eq 2) 'create beside foreign rule'
$mock.rules[1].Enabled='False'
$data = ConvertFrom-Json -InputObject (& $query)
Assert-Result (@($data).Count -eq 1 -and $data.enabled -eq $false) 'disabled rule and group filtering'
Assert-Result ((& $setRule $id $file block) -eq 'OK' -and $mock.removed -eq 0 -and $mock.rules.Count -eq 2) 'in-place repair'
Assert-Result ((& $setRule $id 'missing.exe' allow) -like 'ERR:*' -and $mock.removed -eq 0) 'path mismatch'
$mock.deny=$true
Assert-Result ((& $setRule $id $file allow) -like 'ERR:*' -and $mock.rules.Count -eq 2) 'delete failure'
$mock.deny=$false
Assert-Result ((& $setRule $id $file allow) -eq 'OK' -and $mock.rules.Count -eq 1 -and $mock.rules[0].Group -eq 'Other') 'remove owned rule only'
Assert-Result ((& $setRule $id $file allow) -eq 'OK' -and $mock.removed -eq 1) 'repeat release'
$mock.readFailed=$true
$failed=$false
try { & $query | Out-Null } catch { $failed=$true }
Assert-Result $failed 'read failure is not empty list'
Assert-Result ((& $setProfile 'Public,Private') -eq 'OK' -and $mock.names.Count -eq 2) 'multiple profiles'
$mock.missing=$true
Assert-Result ((& $setProfile 'Private') -like 'ERR:*') 'missing profile after write'


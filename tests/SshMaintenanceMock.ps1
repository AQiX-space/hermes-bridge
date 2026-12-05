param([Parameter(Mandatory=$true)][string]$ScriptFile)
$ErrorActionPreference='Stop'
$scriptText=Get-Content -LiteralPath $ScriptFile -Raw
$tokens=$null; $errors=$null
[System.Management.Automation.Language.Parser]::ParseInput($scriptText,[ref]$tokens,[ref]$errors)|Out-Null
if($errors.Count){throw "PowerShell repair script parse error: $($errors[0])"}
if($scriptText -notmatch 'exit 0\s*$'){throw 'No success exit status'}
$scriptText=$scriptText -replace 'exit 0\s*$',''
function Get-Service { param($Name,$ErrorAction) return $script:sshd }
function Get-CimInstance { param($ClassName,$Filter) return [pscustomobject]@{StartMode=$script:startup} }
function Get-NetFirewallRule { param($Name,$ErrorAction)
 if($Name -eq 'Hermes-OpenSSH-Server-LAN'){return $script:ours}
 if($Name -eq 'OpenSSH-Server-In-TCP'){return $script:default}
 throw 'Unknown firewall rule'
}
function Get-NetFirewallPortFilter { process { return [pscustomobject]@{Protocol=$_.Protocol;LocalPort=$_.LocalPort} } }
function Get-NetFirewallAddressFilter { process { return [pscustomobject]@{RemoteAddress=$_.RemoteAddress} } }
function Set-Service {param($Name,$StartupType,$ErrorAction) $script:set++ ;$script:startup='Auto'}
function Start-Service {param($Name,$ErrorAction) $script:start++;$script:sshd.Status='Running'}
function New-NetFirewallRule {param($Name,$DisplayName,$Direction,$Enabled,$Action,$Protocol,$LocalPort,$Profile,$RemoteAddress,$ErrorAction)
 $script:add++
 if($Name -ne 'Hermes-OpenSSH-Server-LAN' -or $RemoteAddress -ne 'LocalSubnet' -or ((@($Profile) -join ',') -ne 'Domain,Private')){throw 'Unsafe new firewall exposure'}
 $script:ours=[pscustomobject]@{Enabled='True';Direction='Inbound';Action='Allow';Protocol='TCP';LocalPort='22';RemoteAddress=@('LocalSubnet')}
}
function Enable-NetFirewallRule {param($Name,$ErrorAction) $script:enable++;$script:ours.Enabled='True'}
function Reset-Scenario {
 $script:sshd=[pscustomobject]@{Status='Stopped'}
 $script:startup='Manual';$script:ours=$null;$script:default=$null
 $script:set=0;$script:start=0;$script:add=0;$script:enable=0
}
Reset-Scenario
Invoke-Expression $scriptText
if($script:set -ne 1 -or $script:start -ne 1 -or $script:add -ne 1 -or $script:enable -ne 0){throw 'Missing service repair and private-LAN rule'}
Write-Output 'PASS: missing rule creates only Hermes private LAN TCP/22 and starts SSHD'
Reset-Scenario
$script:sshd.Status='Running';$script:startup='Auto'
$script:default=[pscustomobject]@{Enabled='True';Direction='Inbound';Action='Allow';Protocol='TCP';LocalPort='22'}
Invoke-Expression $scriptText
if(($script:set+$script:start+$script:add+$script:enable) -ne 0){throw 'Idempotence failed: healthy service/rule modified'}
Write-Output 'PASS: preexisting enabled rule and running SSHD preserved'
Reset-Scenario
$script:ours=[pscustomobject]@{Enabled='False';Direction='Inbound';Action='Allow';Protocol='TCP';LocalPort='22';RemoteAddress=@('LocalSubnet')}
Invoke-Expression $scriptText
if($script:enable -ne 1 -or $script:add -ne 0){throw 'Existing Hermes LAN rule not re-enabled safely'}
Write-Output 'PASS: only expected Hermes-owned LAN rule may be enabled'
Reset-Scenario
$script:ours=[pscustomobject]@{Enabled='True';Direction='Inbound';Action='Allow';Protocol='TCP';LocalPort='22';RemoteAddress=@('Any')}
$raised=$false
try{Invoke-Expression $scriptText}catch{$raised=$true}
if(!$raised -or ($script:set+$script:start+$script:add+$script:enable) -ne 0){throw 'Unexpected exposed rule altered'}
Write-Output 'PASS: suspicious existing rule fails closed'
Reset-Scenario
$script:sshd=$null
$raised=$false
try{Invoke-Expression $scriptText}catch{$raised=$true}
if(!$raised -or ($script:set+$script:start+$script:add+$script:enable) -ne 0){throw 'Missing server altered system'}
Write-Output 'PASS: missing SSH Server does not trigger implicit install or firewall changes'

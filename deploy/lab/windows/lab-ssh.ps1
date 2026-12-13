<# SSH to a lab VM over its host-only IP.
   Usage (from the checkout root): .\deploy\lab\windows\lab-ssh.ps1 decoy|wazuh [-Pre] [command...]
   wazuh : user vagrant, per-machine Vagrant key, port 22.
   decoy : AFTER hardening only the lab admin 'alice' (key C:\lab\keys\lab_admin, or $env:MM_LAB_KEY) can log in, on 2200.
           -Pre = BEFORE hardening: user vagrant, Vagrant key, port 22. #>
param([Parameter(Mandatory, Position = 0)][ValidateSet('wazuh', 'decoy')][string]$Role, [switch]$Pre,
      [Parameter(ValueFromRemainingArguments)][string[]]$Command)
. "$PSScriptRoot\lab-common.ps1"
$vm = Get-LabVmName $Role
$root = Resolve-Path "$PSScriptRoot\..\..\.."
$vagrantKey = Join-Path $root ".vagrant\machines\$vm\virtualbox\private_key"
if ($Role -eq 'decoy' -and -not $Pre) {
    $key = if ($env:MM_LAB_KEY) { $env:MM_LAB_KEY } else { 'C:\lab\keys\lab_admin' }
    $user = 'alice'; $port = 2200
} else {
    $key = $vagrantKey; $user = 'vagrant'; $port = if ($Role -eq 'decoy') { 22 } else { $script:LabSshPort['wazuh'] }
}
if (-not (Test-Path $key)) { throw "key not found: $key" }
ssh -i $key -p $port -o LogLevel=ERROR -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$root\.vagrant\lab_known_hosts" "$user@$($script:LabIp[$Role])" @Command

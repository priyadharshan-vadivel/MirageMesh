<# SSH to a lab VM over the host-only IP using the per-machine Vagrant key.
   Usage (from the checkout root): .\deploy\lab\windows\lab-ssh.ps1 decoy|wazuh [command...]
   The decoy's real sshd is on 2200 once hardened (before that use `vagrant ssh mirage-decoy`). #>
param([Parameter(Mandatory)][ValidateSet('wazuh', 'decoy')][string]$Role, [Parameter(ValueFromRemainingArguments)][string[]]$Command)
. "$PSScriptRoot\lab-common.ps1"
$vm = Get-LabVmName $Role
$root = Resolve-Path "$PSScriptRoot\..\..\.."
$key = Join-Path $root ".vagrant\machines\$vm\virtualbox\private_key"
if (-not (Test-Path $key)) { throw "key not found: $key (run from the Windows checkout after 'vagrant up')" }
ssh -i $key -p $script:LabSshPort[$Role] -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$root\.vagrant\lab_known_hosts" "vagrant@$($script:LabIp[$Role])" @Command

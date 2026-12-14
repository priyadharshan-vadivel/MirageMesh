<# Unplug the NAT adapter (adapter 1) of the lab VMs so nothing but the host-only network remains.
   Usage: .\lab-isolate.ps1 [wazuh|decoy|all]     Only mirage-wazuh / mirage-decoy are ever touched. #>
param([ValidateSet('wazuh', 'decoy', 'all')][string]$Role = 'all')
. "$PSScriptRoot\lab-common.ps1"
$roles = if ($Role -eq 'all') { 'wazuh', 'decoy' } else { @($Role) }
foreach ($r in $roles) {
    $vm = Get-LabVmName $r
    if ((Get-VmState $vm) -ne 'running') { Write-Warning "$vm is not running; skipped"; continue }
    Invoke-VBox controlvm $vm setlinkstate1 off
    Write-Host "${vm}: NAT cable unplugged (host-only only)"
}

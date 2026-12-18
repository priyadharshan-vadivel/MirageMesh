<# Re-plug the NAT adapter (for apt/pip/git during provisioning or maintenance). Reverse of lab-isolate.
   Usage: .\lab-connect.ps1 [wazuh|decoy|all]      Run lab-isolate again when you are done. #>
param([ValidateSet('wazuh', 'decoy', 'all')][string]$Role = 'all')
. "$PSScriptRoot\lab-common.ps1"
$roles = if ($Role -eq 'all') { 'wazuh', 'decoy' } else { @($Role) }
foreach ($r in $roles) {
    $vm = Get-LabVmName $r
    if ((Get-VmState $vm) -ne 'running') { Write-Warning "$vm is not running; skipped"; continue }
    Invoke-VBox controlvm $vm setlinkstate1 on
    Write-Host "${vm}: NAT cable plugged in"
}

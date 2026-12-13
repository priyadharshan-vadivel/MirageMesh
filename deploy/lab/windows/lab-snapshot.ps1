<# Take / restore / list snapshots of the lab VMs through VBoxManage (works after hardening, unlike vagrant ssh).
   Usage: .\lab-snapshot.ps1 take|restore|list <name> [wazuh|decoy|all]
   Restore powers the VM off first (poweroff, not graceful) and leaves it stopped: start it with
   VBoxManage startvm <vm> --type headless, then run lab-isolate again if NAT was on at snapshot time. #>
param([Parameter(Mandatory)][ValidateSet('take', 'restore', 'list')][string]$Action, [string]$Name = 'snap', [ValidateSet('wazuh', 'decoy', 'all')][string]$Role = 'all')
. "$PSScriptRoot\lab-common.ps1"
$roles = if ($Role -eq 'all') { 'wazuh', 'decoy' } else { @($Role) }
foreach ($r in $roles) {
    $vm = Get-LabVmName $r
    switch ($Action) {
        'take'    { Invoke-VBox snapshot $vm take $Name --live }
        'restore' { if ((Get-VmState $vm) -eq 'running') { Invoke-VBox controlvm $vm poweroff }; Start-Sleep 3; Invoke-VBox snapshot $vm restore $Name }
        'list'    { & $script:VBoxManage snapshot $vm list }
    }
}

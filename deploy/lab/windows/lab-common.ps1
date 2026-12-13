# Shared by the lab-*.ps1 scripts. Only the two VMs created by this Vagrantfile can ever be targeted.
$script:VBoxManage = if ($env:VBOXMANAGE) { $env:VBOXMANAGE } else { 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' }
$script:LabVMs = @{ 'wazuh' = 'mirage-wazuh'; 'decoy' = 'mirage-decoy' }
$script:Subnet = if ($env:MM_SUBNET) { $env:MM_SUBNET } else { '192.168.60' }
$script:LabIp = @{ 'wazuh' = "$($script:Subnet).10"; 'decoy' = "$($script:Subnet).11" }
$script:LabSshPort = @{ 'wazuh' = 22; 'decoy' = 2200 }   # decoy: real sshd lives on the management port after hardening

function Get-LabVmName([string]$Role) {
    if (-not $script:LabVMs.ContainsKey($Role)) { throw "role must be one of: $($script:LabVMs.Keys -join ', ')" }
    $script:LabVMs[$Role]
}
function Invoke-VBox { & $script:VBoxManage @args; if ($LASTEXITCODE -ne 0) { throw "VBoxManage $($args -join ' ') failed ($LASTEXITCODE)" } }
function Get-VmState([string]$Name) {
    $line = & $script:VBoxManage showvminfo $Name --machinereadable | Select-String '^VMState='
    if (-not $line) { throw "VM $Name not found" }
    ($line.ToString() -split '=')[1].Trim('"')
}

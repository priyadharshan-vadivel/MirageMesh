<# READ-ONLY pre-flight checks. Changes nothing. Run before 'vagrant up'. #>
. "$PSScriptRoot\lab-common.ps1"
$bad = 0
function Report($ok, $msg) { if ($ok) { Write-Host "PASS $msg" } else { Write-Host "FAIL $msg"; $script:bad++ } }

$vg = Get-Command vagrant -ErrorAction SilentlyContinue
Report ($null -ne $vg) 'vagrant on PATH'
if ($vg) { $v = ((& vagrant --version) -replace 'Vagrant ', '').Trim(); Report ([version]$v -ge [version]'2.4.9') "vagrant $v (>= 2.4.9: first release listing VirtualBox 7.2 support)" }
Report (Test-Path $script:VBoxManage) "VBoxManage found at $script:VBoxManage"
if (Test-Path $script:VBoxManage) {
    $vb = (& $script:VBoxManage --version).Trim(); Write-Host "INFO VirtualBox $vb (Vagrant 2.4.9 docs list 7.2.x as supported)"
    Write-Host 'INFO host-only interfaces now (the new subnet must not collide):'; & $script:VBoxManage list hostonlyifs | Select-String 'Name:|IPAddress:'
    Write-Host 'INFO existing VMs (they are never touched):'; & $script:VBoxManage list vms
}
$os = Get-CimInstance Win32_OperatingSystem
$freeGB = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
Write-Host "INFO free RAM: $freeGB GB. Need 2 GB (wazuh, manager profile) + 2 GB (decoy) + headroom; 'full' profile needs 8 + 2."
Report ($freeGB -ge 5) 'free RAM >= 5 GB (close other apps, run: wsl --shutdown)'
Report (-not (Get-Process vmmemWSL, vmmem -ErrorAction SilentlyContinue)) 'WSL2 VM not running (wsl --shutdown frees its memory)'
Report ((Get-Location).Path -notlike '*wsl*') 'not running from a \\wsl$ path'
$key = if ($env:MM_LAB_PUBKEY) { $env:MM_LAB_PUBKEY } else { 'C:/lab/keys/lab_admin.pub' }
Report (Test-Path $key) "lab public key present: $key"
$box = & vagrant box list 2>$null | Select-String 'bento/ubuntu-24.04'
Write-Host "INFO box cache: $(if ($box) { $box } else { 'bento/ubuntu-24.04 not downloaded yet (about 0.6 GB on first up; version pinned in the Vagrantfile)' })"
if ($bad) { Write-Host "$bad check(s) failed"; exit 1 } else { Write-Host 'pre-flight OK' }

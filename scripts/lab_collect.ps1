<# Gather the lab evidence into ONE folder for review. READ-ONLY on the VMs (it only runs status commands).
   Usage (from the checkout root, PowerShell):
     powershell -File scripts\lab_collect.ps1 -Stage pre     # BEFORE hardening: verify-decoy + agent_control
     powershell -File scripts\lab_collect.ps1 -Stage post    # AFTER hardening: everything else
   -Stage post also writes the last -Lines (default 5000) lines of the raw auth.log, audit.log and cowrie.json into
   corpora\samples\<source>\captured\ (redacted; review before committing).
   Both stages write into the same folder (-Out, default C:\lab\collect). Every text file passes through Redact():
   private-key blocks, password/secret/token assignments, the lab-only passwords and the honeytoken secret are replaced
   by <redacted>. Private key FILES are never copied. Still skim the folder before sharing it. #>
param([ValidateSet('pre', 'post')][string]$Stage = 'post', [string]$Out = 'C:\lab\collect', [int]$Lines = 5000)
$ErrorActionPreference = 'Continue'
$lab = Join-Path (Resolve-Path "$PSScriptRoot\..") 'deploy\lab\windows'
$root = Resolve-Path "$PSScriptRoot\.."
New-Item -ItemType Directory -Force $Out | Out-Null

function Redact([string]$Text) {
    $t = $Text -replace '(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----', '<redacted private key>'
    $t = $t -replace '(?i)"(pass(word|wd)?|secret|token|api[_-]?key)"\s*:\s*"[^"]*"', '"$1": "<redacted>"'
    $t = $t -replace '(?i)(login attempt \[[^/\]]*/)[^\]]*\]', '$1<redacted>]'
    $t = $t -replace '(?i)Bearer\s+\S+', 'Bearer <redacted>'
    $t = $t -replace '(?i)((pass(word|wd)?|secret|token|api[_-]?key|aws_secret_access_key|authorization)["'' ]*[:=]\s*)(?!"|<redacted>)(\S+)', '$1<redacted>'
    foreach ($s in 'Mirage-Lab-Not-A-Secret-1', 'lab-decoy-root-pw', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY') { $t = $t.Replace($s, '<redacted>') }
    $t
}
function Save([string]$Name, $Content) {
    $text = if ($Content -is [array]) { $Content -join "`n" } else { [string]$Content }
    [IO.File]::WriteAllText((Join-Path $Out $Name), (Redact $text) + "`n", (New-Object Text.UTF8Encoding $false))
    Write-Host "wrote $Name"
}
function SaveCaptured([string]$Source, [string]$Name, $Content) {   # real lab output -> corpora/samples/<source>/captured/
    $dir = Join-Path $root "corpora\samples\$Source\captured"
    New-Item -ItemType Directory -Force $dir | Out-Null
    $text = if ($Content -is [array]) { $Content -join "`n" } else { [string]$Content }
    [IO.File]::WriteAllText((Join-Path $dir $Name), (Redact $text) + "`n", (New-Object Text.UTF8Encoding $false))
    Write-Host "wrote corpora\samples\$Source\captured\$Name"
}
function Run-LabSsh([string]$Role, [string]$Cmd, [switch]$Pre) {
    if ($Pre) { & "$lab\lab-ssh.ps1" $Role -Pre $Cmd 2>&1 } else { & "$lab\lab-ssh.ps1" $Role $Cmd 2>&1 }
}

if ($Stage -eq 'pre') {
    Save 'agent_control.pre.txt' (Run-LabSsh wazuh 'sudo /var/ossec/bin/agent_control -l')
    Save 'verify-decoy.pre.txt'  (Run-LabSsh decoy 'sudo verify-decoy.sh; echo exit=$?' -Pre)
    return
}
Save 'agent_control.post.txt' (Run-LabSsh wazuh 'sudo /var/ossec/bin/agent_control -l')
Save 'verify-decoy.post.txt'  (Run-LabSsh decoy 'sudo verify-decoy.sh; echo exit=$?')
Save 'sshd-effective.txt'     (Run-LabSsh decoy "sudo sshd -T | grep -iE '^(port|listenaddress|allowusers|permitrootlogin|passwordauthentication)'")
Save 'logtest-probe.txt'      (Run-LabSsh wazuh 'sudo python3 /usr/local/bin/wazuh_logtest.py /tmp/contract_events.jsonl /tmp/probe_out.jsonl --probe')
$contract = Join-Path $root 'docs\data\lab_contract.json'
if (Test-Path $contract) { Save 'lab_contract.json' (Get-Content $contract -Raw) } else { Write-Warning "missing $contract (run lab_contract.py compare first)" }
$names = Run-LabSsh decoy 'ls -1t /var/log/mirage-mesh/ar-capture/ 2>/dev/null | head -3'
if (-not $names) { Write-Warning 'no captured active-response message on the decoy' }
foreach ($n in @($names) | Where-Object { $_ -match '^[0-9]+\.json$' }) {   # name pattern checked: it goes into a remote command
    Save "ar-message-$n" (Run-LabSsh decoy "cat /var/log/mirage-mesh/ar-capture/$n")
}
# raw native logs from the live run -> captured samples (redacted; adapter tests run on them when present)
SaveCaptured 'authlog' 'auth.log'    (Run-LabSsh decoy "sudo tail -n $Lines /var/log/auth.log")
SaveCaptured 'auditd'  'audit.log'   (Run-LabSsh decoy "sudo tail -n $Lines /var/log/audit/audit.log")
SaveCaptured 'cowrie'  'cowrie.json' (Run-LabSsh decoy "sudo tail -n $Lines /opt/cowrie-run/var/log/cowrie/cowrie.json")
Save 'decoy-active-responses.log.txt' (Run-LabSsh decoy 'sudo tail -n 60 /var/ossec/logs/active-responses.log')
Save 'decoy-agent-ossec.log.txt'      (Run-LabSsh decoy 'sudo tail -n 60 /var/ossec/logs/ossec.log')
Save 'decoy-orchestration.log.txt'    (Run-LabSsh decoy 'sudo tail -n 60 /var/log/mirage-mesh/orchestration.log')
Save 'wazuh-manager-ossec.log.txt'    (Run-LabSsh wazuh 'sudo tail -n 80 /var/ossec/logs/ossec.log')
Save 'wazuh-latest-alerts.txt'        (Run-LabSsh wazuh 'sudo tail -n 5 /var/ossec/logs/alerts/alerts.json')
$vbox = if ($env:VBOXMANAGE) { $env:VBOXMANAGE } else { 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' }
Save 'versions.txt' (@((Run-LabSsh wazuh 'dpkg-query -W wazuh-manager'), (Run-LabSsh decoy 'dpkg-query -W wazuh-agent'), (& vagrant --version), (& $vbox --version)))
Write-Host "`nCollected into $Out . Skim it, then share the folder."

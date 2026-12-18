# Lab setup (T14): Vagrant + VirtualBox, two Ubuntu 24.04 VMs

Everything in this document is for YOU to run. T14 only wrote scripts and configs; no VM was started, nothing
was installed, and the existing `linux` VM and the `192.168.10.1` host-only adapter are never referenced by
any script (VM names are fixed to `mirage-wazuh` / `mirage-decoy`; subnet `192.168.60.0/24`).

**Label for every number measured here: "VirtualBox on WSL2 hypervisor".** E9 (live-lab latency) is an
EXTENSION and is never compared with the paper's Table VII.

## 1. Design in one screen

| VM | IP (host-only) | Size | Role |
|---|---|---|---|
| `mirage-wazuh` | 192.168.60.10 | profile `manager`: 2 vCPU / 2 GiB (default). profile `full` (demo only): 4 vCPU / 8 GiB | Wazuh 4.14.11 manager (`full`: + indexer + dashboard) |
| `mirage-decoy` | 192.168.60.11 | 2 vCPU / 2 GiB | Cowrie, decoy account, fake admin, honeytoken, auditd, Wazuh agent, tailers |
| Windows host | 192.168.60.1 | n/a | attacker (`scripts/lab_attack.py`), admin SSH, payload server |

* Decoy host after hardening: Cowrie answers on **22** (iptables REDIRECT 22->2222 for the host-only IP);
  real sshd is on **2200**, bound to 192.168.60.11 only with `AllowUsers backup-admin alice`; `backup-admin` logs in
  by password only, has no keys and is **not** a sudoer; the lab admin `alice` is key-only (sudo). After hardening the
  Vagrant `vagrant` user can no longer log in to the decoy (use `lab-ssh.ps1`, which uses `alice`).
* Event path: native log -> tailer (`mirage-mesh-tail@network|system|data`) / gunicorn fake admin ->
  `/var/log/mirage-mesh/<decoy_id>.jsonl` -> Wazuh agent -> manager rules 100200-100210 -> active response
  (`location local`, the decoy host) -> `mirage_mesh_handler` (tees stdin to `ar-capture/`, then the pipeline).
* NAT is needed only for provisioning (apt, pip, git). Afterwards `lab-isolate` unplugs it
  (`VBoxManage controlvm <vm> setlinkstate1 off`); `lab-connect` plugs it back.
* Substitution: **Ubuntu 24.04 replaces the paper's 26.04** (Wazuh's supported-OS list reaches 24.04).

## 2. Facts and their status (read before trusting a number)

I could not read Wazuh's docs pages verbatim (the fetcher returned page text through a summariser), so those
rows say "summary". Rows marked verbatim come from raw source files or JSON.

| Fact | Value used | Status / source |
|---|---|---|
| Wazuh release pinned | **4.14.11** (package `4.14.11-1`), variable `WAZUH_VERSION` in the Vagrantfile | Title line verbatim: "4.14.11 Release notes - 25 November 2026" (https://documentation.wazuh.com/current/release-notes/release-4-14-11.html). Package name `-1` revision: summary of https://documentation.wazuh.com/current/installation-guide/packages-list.html. The provisioner runs `apt-cache madison` and **aborts if `4.14.11-1` is missing**. |
| Manager RAM | **2 GiB / 2 vCPU** (variable `MM_WAZUH_RAM`) | Summary of https://documentation.wazuh.com/current/installation-guide/wazuh-server/index.html, "Hardware recommendations": Wazuh server Minimum 2 GB RAM / 2 cores, Recommended 4 GB / 8 cores. The summariser said the Minimum/Recommended grouping was inferred from column order. The quickstart page gives 4 vCPU / 8 GiB for 1-25 agents of the all-in-one stack, which is the `full` profile. **If the manager swaps or wazuh-analysisd is OOM-killed, rerun with `MM_WAZUH_RAM=4096`** and record it. |
| Pinning syntax `pkg=ver-1` + `apt-mark hold` | as in scripts | Standard apt; **not** shown on the Wazuh pages (the pages only show the deb file names). Guarded by the madison check. |
| Repo + GPG key | `deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main`, key from `https://packages.wazuh.com/key/GPG-KEY-WAZUH` | Summary of the server step-by-step page. |
| Active response | `<command>` (name, executable, `timeout_allowed no`) + `<active-response>` (`location local`, `rules_group`) | Summary of the Wazuh `commands` / `active-response` reference pages. `local` = runs on the agent that generated the event. |
| AR stdin | one JSON line, keys `version`, `origin`, `command`, `parameters{extra_args,alert,program}` | Summary of the custom-AR page; execd.c (v4.14.11, verbatim) writes `cJSON` + `\n` to the script's stdin and starts it with **no argv beyond its path**. Whether execd passes environment variables: **not determinable from execd.c**; the wrapper hard-codes paths instead. |
| Logtest socket | `/var/ossec/queue/sockets/logtest`, 4-byte little-endian length prefix | Verbatim: `framework/wazuh/core/common.py` (`LOGTEST_SOCKET`) and `wazuh_socket.py` (`pack("<I", ...)`) at tag v4.14.11. |
| Logtest request JSON | `{"version":1,"command":"log_processing","parameters":{event,log_format,location,token}}` | **Verified in T15** on `wazuh-manager 4.14.11-1`: the probe returned `"error": 0`, decoder `json`, rule 100201. `wazuh_logtest.py --probe` still prints the raw reply for one line first. |
| API default password | not used | Package installs generate the password; I use the root-only socket instead. |
| Cowrie | tag **v3.1.11** (2026-12-07), `pip install` of the tagged clone, `cowrie init` once | Verbatim JSON from the GitHub API; `requires-python >=3.11` (24.04 ships 3.12); `cowrie init` refuses to overwrite (guarded). |
| Cowrie JSON log | `var/log/cowrie/cowrie.json` under the working dir `/opt/cowrie-run` | Verbatim from v3.1.11 `cowrie.cfg.dist` (`[output_jsonlog] logfile = ${honeypot:log_path}/cowrie.json`, `log_path = var/log/cowrie`). |
| Cowrie userdb | `etc/userdb.txt`, `user:x:password`, first match wins | Format verbatim from `userdb.example`; the **key that selects the file was not found**, the install page says the file is `etc/userdb.txt` (default). |
| Cowrie systemd | `twistd --umask 0022 --nodaemon --pidfile= -l - cowrie` | Verbatim from the shipped unit; paths changed. |
| Vagrant | **2.4.9** (latest on the install page) | Changelog verbatim: VirtualBox 7.1 added in 2.4.2, **7.2 added in 2.4.9** ("provider/virtualbox: Add support for VirtualBox 7.2"). Provider docs list `7.2.x`. 7.2.2 + Windows Hypervisor Platform / WSL2 is **not** mentioned anywhere I read. |
| Box | `bento/ubuntu-24.04` **202510.26.0**, `box_architecture = "amd64"` | JSON verbatim: virtualbox amd64 present; the box's *default* arch for that version is arm64, hence the explicit setting. Built with VirtualBox 7.2.4 (build note only). |
| Host-only range | `192.168.60.0/24` | VirtualBox 7 may restrict host-only ranges to `192.168.56.0/21`; I could not confirm it applies on Windows, so the subnet sits inside that range (and away from 192.168.10.0/24). |

## 3. Pre-flight checklist (read-only)

Run `deploy\lab\windows\lab-preflight.ps1`. It checks and prints, and changes nothing:

- [ ] Vagrant >= 2.4.9 (first release listing VirtualBox 7.2 support). Your VirtualBox is 7.2.2.
- [ ] `VBoxManage` found at `C:\Program Files\Oracle\VirtualBox\VBoxManage.exe` (not on PATH; scripts use the full path).
- [ ] `VBoxManage list hostonlyifs` shows no interface on 192.168.60.0/24 (and your 192.168.10.1 one stays as is).
- [ ] Free RAM >= 5 GB (2 + 2 + headroom; the `full` profile needs 8 + 2). You had ~2 GB free earlier: close apps and run `wsl --shutdown`.
- [ ] Box `bento/ubuntu-24.04` 202510.26.0 (about 0.6 GB download on first `up`; the version is pinned).
- [ ] Not inside a `\\wsl$` path; lab public key exists.

## 4. Commands, in order

Lines starting `PS>` run in PowerShell; `WSL>` in the WSL Ubuntu shell. Nothing below is run for you.

**Step 1: Windows checkout (never run Vagrant from `\\wsl$`)**
```
WSL>  mkdir -p /mnt/c/lab && git clone ~/mirage-mesh /mnt/c/lab/mirage-mesh
```
To update later, after new commits in the WSL repo (`~/mirage-mesh`):
```
WSL>  git -C /mnt/c/lab/mirage-mesh pull ~/mirage-mesh master
```
The repo's `.gitattributes` keeps LF line endings, which the guest scripts need.

**Step 2: install Vagrant 2.4.9** (installer from https://developer.hashicorp.com/vagrant/install, Windows AMD64), then in a NEW PowerShell: `vagrant --version`.

**Step 3: lab SSH key for the benign admin user `alice`**
```
PS>  New-Item -ItemType Directory C:\lab\keys -Force | Out-Null
PS>  ssh-keygen -t ed25519 -f C:\lab\keys\lab_admin -N '""'
```

**Step 4: free memory and pre-flight**
```
PS>  wsl --shutdown
PS>  cd C:\lab\mirage-mesh
PS>  powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-preflight.ps1
```

**Step 5: bring the VMs up (Wazuh first; the decoy agent enrols against it)**
```
PS>  vagrant up mirage-wazuh
PS>  vagrant ssh mirage-wazuh -c "sudo systemctl is-active wazuh-manager; dpkg-query -W wazuh-manager"
PS>  vagrant up mirage-decoy
PS>  vagrant ssh mirage-wazuh -c "sudo /var/ossec/bin/agent_control -l"      # decoy agent should be Active
PS>  vagrant ssh mirage-decoy -c "sudo verify-decoy.sh"                     # every line PASS (hardening lines absent)
PS>  powershell -ExecutionPolicy Bypass -File scripts\lab_collect.ps1 -Stage pre                     # saves the "before hardening" evidence
```
Demo profile instead (never for experiments): `$env:MM_WAZUH_PROFILE='full'; vagrant up mirage-wazuh`.
If the manager needs more memory: `$env:MM_WAZUH_RAM='4096'` before `vagrant up`.

**Step 6: snapshot, harden, isolate**
```
PS>  powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-snapshot.ps1 take provisioned
PS>  vagrant provision mirage-decoy --provision-with harden
PS>  Start-Sleep 20
PS>  powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-ssh.ps1 decoy "sudo verify-decoy.sh"   # now includes HARDENED lines (as alice)
PS>  powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-isolate.ps1 all
PS>  powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-snapshot.ps1 take isolated
```
After hardening, `vagrant ssh/provision/halt` on the decoy no longer work (sshd moved, NAT unplugged). Use
`lab-ssh.ps1`, `lab-snapshot.ps1`, and `VBoxManage controlvm mirage-decoy acpipowerbutton`. To change anything
on the decoy: `lab-snapshot.ps1 restore provisioned`, edit, re-harden. To use apt/pip again: `lab-connect.ps1`, then `lab-isolate.ps1`.

**Step 7: Wazuh contract checks** (correctness, not timing)
```
PS>  .\.venv\Scripts\python scripts\lab_contract.py export --out results\contract_events.jsonl
PS>  $k = ".vagrant\machines\mirage-wazuh\virtualbox\private_key"
PS>  scp -o StrictHostKeyChecking=accept-new -i $k results\contract_events.jsonl vagrant@192.168.60.10:/tmp/
PS>  powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-ssh.ps1 wazuh "sudo python3 /usr/local/bin/wazuh_logtest.py /tmp/contract_events.jsonl /tmp/logtest.jsonl --probe"
```
Read the probe output. If it is an error about the request, STOP and send it to me. If it shows a rule for the event:
```
PS>  powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-ssh.ps1 wazuh "sudo python3 /usr/local/bin/wazuh_logtest.py /tmp/contract_events.jsonl /tmp/logtest.jsonl"
PS>  scp -o StrictHostKeyChecking=accept-new -i $k vagrant@192.168.60.10:/tmp/logtest.jsonl results\logtest.jsonl
PS>  .\.venv\Scripts\python scripts\lab_contract.py compare --events results\contract_events.jsonl --logtest results\logtest.jsonl
```
`docs/data/lab_contract.json` records, per event: Python rule set vs the rule Wazuh really chose, and for the
critical events whether 100210 alone alerts and whether the per-layer MITRE tags survive (risk **R7**, Q8). Q8
is decided by you after reading it.

**Step 8: capture one real active-response message** (becomes a contract-test fixture)
```
PS>  curl.exe -s http://192.168.60.11:8080/admin | Out-Null       # one software-decoy event
PS>  Start-Sleep 10
PS>  powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-ssh.ps1 decoy "ls -l /var/log/mirage-mesh/ar-capture/"
PS>  scp -o StrictHostKeyChecking=accept-new -i C:\lab\keys\lab_admin -P 2200 "alice@192.168.60.11:/var/log/mirage-mesh/ar-capture/*.json" tests\fixtures\wazuh\
PS>  .\.venv\Scripts\python -m pytest tests\pipeline\test_ar_contract.py -q
```
Look at the fixture before committing it (it holds the agent name and IPs, all lab-internal). If the capture
directory is empty, the AR did not fire: send me the `ls` output and `/var/ossec/logs/active-responses.log`.

**Step 8b: collect the evidence in one folder** (keys and passwords are stripped; skim before sharing)
```
PS>  powershell -ExecutionPolicy Bypass -File scripts\lab_collect.ps1 -Stage post        # default folder C:\lab\collect
```

**Step 9: attacker smoke test** (T15 is the real run; this only proves the plumbing)
```
PS>  uv pip install -e ".[lab]"       # adds paramiko to the project venv (docs/DEPLOY.md Part A creates it with uv)
PS>  .\.venv\Scripts\python scripts\lab_attack.py --decoy 192.168.60.11 --dry-run
PS>  .\.venv\Scripts\python scripts\lab_attack.py --decoy 192.168.60.11 --key C:\lab\keys\lab_admin --only benign --benign-per-category 1
```
The full replay (all 12 attack sessions plus benign activity; appends to `results\lab_actions.jsonl`):
```
PS>  .\.venv\Scripts\python scripts\lab_attack.py --decoy 192.168.60.11 --key C:\lab\keys\lab_admin --payload-bind 192.168.60.1
```
Optional firewall rule for the payload server (Cowrie 3.1.11 blocks the download anyway, see known difference 9);
run elevated, after the host-only adapter exists, replacing the alias with the one `Get-NetAdapter` shows:
`New-NetFirewallRule -DisplayName "mirage-lab payload" -Direction Inbound -Protocol TCP -LocalPort 8000 -RemoteAddress 192.168.60.0/24 -InterfaceAlias "VirtualBox Host-Only Network #N" -Action Allow`

**Teardown (only these two VMs):** `vagrant destroy mirage-decoy mirage-wazuh`. Never use `vagrant global-status` to delete anything.

## 5. Expected live coverage

Live kill-chain coverage is expected to be **6/7**: the delivery stage is reached only by `ssh_file_download`, which
cannot fire here (known difference #9; Cowrie blocks `wget` to private addresses and the lab stays isolated). The
harness covers **7/7** (E5). The live run reports 6/7 and labels the gap. A possible upload-based mapping is only a
proposal: `docs/proposals/delivery_upload.md`. The knowledge base is unchanged.

## 6. Troubleshooting

**After hardening, NEVER run `vagrant provision` (or `vagrant up --provision`, `vagrant reload --provision`) on the decoy.**
Its SSH path is gone (sshd moved to 2200, `vagrant` user denied, NAT unplugged), so Vagrant cannot connect and a
half-applied provision could leave the VM in an unknown state. To re-provision: restore the `provisioned` snapshot
(`lab-snapshot.ps1 restore provisioned decoy`, then `VBoxManage startvm mirage-decoy --type headless`, and
`lab-connect.ps1 decoy` if NAT is off), run `vagrant provision mirage-decoy`, verify, then harden again
(`vagrant provision mirage-decoy --provision-with harden`), `lab-isolate.ps1`, and take a new snapshot.

General: run `scripts\lab_collect.ps1` and send the folder. Paths below are on the VM unless marked PS. Commands marked
(from memory) are standard Wazuh/VirtualBox tooling that I did not verify against fetched pages.

**`vagrant up` hangs at "Waiting for machine to boot"** (VirtualBox with a WSL2/Hyper-V/Windows Hypervisor Platform backend is slow, and can stall)
1. Wait the full `boot_timeout` (600 s in the Vagrantfile). A first boot after the box import is the slowest.
2. `wsl --shutdown`, close memory-heavy apps, retry. Check free RAM with `lab-preflight.ps1`.
3. PS: `vagrant halt mirage-wazuh -f` (or `VBoxManage controlvm mirage-wazuh poweroff`, lab VMs only), then `vagrant up --debug 2>&1 | Tee-Object up.log`.
4. Look at the VM log: `%USERPROFILE%\VirtualBox VMs\<vm>\Logs\VBox.log` (search for `NEM`, `VERR_`, `Guru`). Send me the last ~100 lines and `up.log`; do not change Windows hypervisor settings on your own.
5. `VBoxManage showvminfo mirage-wazuh --machinereadable | findstr VMState` shows whether the VM is running while Vagrant still waits (SSH not reachable yet vs VM not started).
6. As a diagnostic only, try 1 vCPU (edit `vb.cpus`); record it, because it changes every timing.

**Agent is not "Active" in `agent_control -l`**
1. Decoy: `sudo systemctl status wazuh-agent`; `sudo tail -n 50 /var/ossec/logs/ossec.log` (look for enrollment / connection errors).
2. Reachability decoy -> manager over the host-only net: `ping -c2 192.168.60.10`; `nc -vz 192.168.60.10 1514` and `1515` (ports from Wazuh's architecture page, summary).
3. Manager: `sudo systemctl status wazuh-manager`; `sudo tail -n 80 /var/ossec/logs/ossec.log`; `sudo ss -ltn | grep -E '1514|1515'`.
4. Agent enrolled before the manager was ready: on the decoy, `sudo systemctl restart wazuh-agent`; if still pending, re-enrol with `sudo /var/ossec/bin/agent-auth -m 192.168.60.10` (from memory; check `ls /var/ossec/bin`) then restart the agent.
5. Clock skew or an old agent record: `date` on both VMs; `sudo /var/ossec/bin/manage_agents -l` on the manager (from memory).

**`wazuh_logtest.py --probe` errors**
* `FileNotFoundError` / connection refused on `/var/ossec/queue/sockets/logtest`: the manager is not running or logtest is disabled (`<rule_test><enabled>` in ossec.conf, summary of the testing page). `sudo ls -l /var/ossec/queue/sockets/`.
* `PermissionError`: run with `sudo`.
* An `"error"` field in the JSON reply, or a request-format complaint: check the Wazuh version first (the layout was verified on 4.14.11 in T15). Do not edit results by hand. Send me the full probe output (`logtest-probe.txt` from `lab_collect.ps1`). Fallback that needs no request format: `sudo /var/ossec/bin/wazuh-logtest`, paste one line from `contract_events.jsonl`, and note the rule it reports.
* Reply shows no rule for any line: rules not loaded. `sudo /var/ossec/bin/wazuh-analysisd -t` (from memory) prints rule-file errors; check `/var/ossec/etc/rules/mirage_mesh_rules.xml` exists and the manager was restarted.
* Timeouts after many lines: the script reuses one session token; if it fails mid-run, rerun the whole file (the output file is rewritten).

**No active-response message captured** (`ar-capture/` empty)
Work down the chain; the first step that fails is the culprit.
1. Event written? Decoy: `tail -n 2 /var/log/mirage-mesh/software-fakeadmin-01.jsonl` (after the `curl` in Step 8).
2. Shipped and matched? Manager: `sudo tail -n 3 /var/ossec/logs/alerts/alerts.json` should show a rule in 100200-100210. If not: the agent's `localfile` blocks (`grep mirage-mesh /var/ossec/etc/ossec.conf` on the decoy) and Wazuh `ossec.log` errors on the manager side.
3. Alert present but no AR: the manager's `ossec.conf` must contain `mirage_mesh_handler` (command + active-response) and the manager must have been restarted; the AR config is pushed to the agent (`/var/ossec/etc/shared/ar.conf` on the agent, from memory). `rules_group` partial matching is unverified: try the exact group name with a trailing comma (`mirage_mesh,`) as a diagnostic and report it.
4. AR triggered but the script failed: decoy `sudo tail -n 60 /var/ossec/logs/active-responses.log`; `ls -l /var/ossec/active-response/bin/mirage_mesh_handler` (must be `-rwxr-x--- root wazuh`).
5. Run the wrapper by hand with a fixture-shaped message: `echo '{}' | sudo /var/ossec/active-response/bin/mirage_mesh_handler` creates a capture file (invalid content is dropped by the pipeline, which is fine for this plumbing test; delete that file so it is not mistaken for a real capture).
6. Handler ran but nothing notified: `sudo tail /var/log/mirage-mesh/orchestration.log /var/log/mirage-mesh/notifications.log`.

**Other**: `Permissions for 'C:\lab\keys\lab_admin' are too open` -> `icacls C:\lab\keys\lab_admin /inheritance:r /grant:r "$($env:USERNAME):(R)"`. `Connection refused` on the decoy port 2200 before hardening is expected (sshd is still on 22; use `lab-ssh.ps1 decoy -Pre ...`).

## 7. What may go wrong on first run (report, do not patch around)

- Box download or `box_architecture`: `vagrant box add bento/ubuntu-24.04 --box-version 202510.26.0 --provider virtualbox --architecture amd64`.
- VirtualBox host-only creation can prompt for UAC; allow it. If it refuses 192.168.60.x, tell me the exact error.
- `cowrie init` or `pip install` of Cowrie failing (build deps) shows in the `vagrant up` log; send it.
- Wazuh `<active-response>` not firing: check rule group semantics (`rules_group` on the shared group fired active response in T15).
- Slow boots and slow fsync are expected under VirtualBox on a WSL2 hypervisor; do not treat them as findings.

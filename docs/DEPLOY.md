# Deploying Mirage Mesh RI on a new machine

Everything you need to set the project up and run it **without help and without Claude Code**. Read section 1, then
follow Part A (code and harness) and, if you want the live lab, Part B.

**What was tested.** Part A, bash commands A1-A7, were run exactly as written on a fresh clone in a new shell, with no reuse
of any existing virtual environment (Ubuntu 26.04 under WSL2; uv 0.13.15 installed Python 3.14.11). The PowerShell
commands A2-A7 were run as written in a fresh Windows checkout (Windows 11, uv 0.11.3, Python 3.14.3); the Windows uv
installer command in A1 was not re-run there because uv was already installed. **Part B has NOT been run
by anyone yet**: every Part B step is "untested until a real lab run". Where a step fails, section 7 says what to
collect and send to the maintainer; do not patch around a failure silently.

Repository: `https://github.com/priyadharshan-vadivel/MirageMesh.git`.
Commands marked `PS>` are Windows PowerShell, `$` are bash (Linux, macOS, WSL, Git Bash).

---

## 1. Overview

Mirage Mesh RI is a reference implementation of the paper *Mirage Mesh: A Multi-Layer Cyber Deception Framework
for Linux Environments*. Four decoys (network SSH honeypot, a decoy system account, a fake admin web page, a
honeytoken file) feed one normaliser, one rule set and one alert pipeline, and an evaluation harness measures the
paper's metrics. The approved plan is `docs/PLAN.md`; working rules are in `CLAUDE.md`.

| Part | What it is | Needs | Produces |
|---|---|---|---|
| **A. Code and reproduction harness** | The Python package, 276 tests, the evaluation harness (E1-E10), the fsync diagnostic and the report builder. Runs on any OS. No VMs, no root, nothing outside the repo folder (apart from installing `uv` and Python). | Git, `uv` | Test/lint results, `results/<timestamp>/` (measurements and a report), a rebuilt `docs/reproduction.md`-style report |
| **B. Live lab** | Two Ubuntu 24.04 VMs (Wazuh manager; decoy host with Cowrie, a decoy account, the fake admin, a honeytoken, auditd and a Wazuh agent) on an isolated host-only network, attacked from the Windows host. | Windows 11, VirtualBox, Vagrant, OpenSSH client (plus everything from Part A) | Wazuh contract-check results (`docs/data/lab_contract.json`), a captured real active-response message, an attack action log, captured real logs, and one evidence folder |

Part B results are labelled **"VirtualBox on WSL2 hypervisor"** and are an extension: live lab timing (E9) is never
compared with the paper's Table VII.

---

## 2. Requirements

### Hardware

Part A: any recent computer; about 1 GB free disk.

Part B (all figures are minimums from this project's design notes unless stated):

| Item | Requirement |
|---|---|
| CPU | 64-bit x86 with hardware virtualisation (Intel VT-x or AMD-V) **enabled in the BIOS/UEFI**; 4 or more cores (the two VMs use 2 vCPU each) |
| RAM | 16 GB installed recommended. Free RAM when you start: **at least 5 GB** (wazuh VM 2 GiB + decoy VM 2 GiB + headroom). The optional demo "full" Wazuh profile needs 8 + 2 GiB, so about 11 GB free. |
| Free disk | Plan for **25 GB** (estimate: box download of roughly 0.6 GB plus two VM disks that grow as they are used) |
| Network | Internet during provisioning only (apt, pip, git, Wazuh packages). After `lab-isolate` the VMs are host-only. |

To check virtualisation on Windows: Task Manager -> Performance -> CPU -> "Virtualization: Enabled". If it says
Disabled, enable it in the BIOS/UEFI (Intel VT-x / AMD SVM Mode), then reboot.

### Software

| Software | Version | Needed for | Download / install |
|---|---|---|---|
| Git | any recent (2.56.1 was current) | A and B | https://git-scm.com/install/windows (Windows) or your package manager |
| uv | latest | A and B | https://docs.astral.sh/uv/getting-started/installation/ (commands in section 4) |
| Python | **CPython 3.14.x** installed by uv (the paper used 3.14.4; the project requires >= 3.12) | A and B | `uv python install 3.14` (section 4) |
| VirtualBox | **7.2.x**; the author's host used **7.2.2** | B | https://www.virtualbox.org/wiki/Downloads (latest 7.2.x) or the old-builds page https://www.virtualbox.org/wiki/Download_Old_Builds_7_2 (7.2.2: https://download.virtualbox.org/virtualbox/7.2.2/VirtualBox-7.2.2-170484-Win.exe) |
| Vagrant | **2.4.9** (the first release listing VirtualBox 7.2 support) | B | https://developer.hashicorp.com/vagrant/install (Windows AMD64 MSI: https://releases.hashicorp.com/vagrant/2.4.9/vagrant_2.4.9_windows_amd64.msi) |
| OpenSSH client (`ssh`, `scp`, `ssh-keygen`) | the Windows optional feature | B | `Get-WindowsCapability -Online \| Where-Object Name -like 'OpenSSH*'`; if the client shows `NotPresent`, in an **Administrator** PowerShell: `Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0` (https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse) |
| WSL2 + Ubuntu | optional | A (comparable benchmarks) | Only if you want to run the benchmarks on a native Linux filesystem like the paper's environment. WSL2 and VirtualBox can coexist but VirtualBox then runs slower. |

Versions above were read from the vendors' pages when this guide was written; newer patch releases are usually fine,
but Vagrant must list your VirtualBox version as supported (`docs/lab_setup.md` section 2).

---

## 3. Get the code

You need to be added as a collaborator on the private repo first (the owner does this in GitHub -> Settings ->
Collaborators). Accept the invitation email, then:

```powershell
PS> New-Item -ItemType Directory C:\lab -Force | Out-Null
PS> git clone https://github.com/<github-user>/<repo>.git C:\lab\mirage-mesh
PS> cd C:\lab\mirage-mesh
```

Git for Windows opens a browser to sign in the first time (Git Credential Manager). Or use the GitHub CLI:
`gh auth login`, then `gh repo clone <github-user>/<repo> C:\lab\mirage-mesh`.

On Linux/macOS: `git clone https://github.com/<github-user>/<repo>.git ~/mirage-mesh && cd ~/mirage-mesh`.

**Optional, for comparable benchmarks:** also clone into your WSL home (a native ext4 filesystem, like the paper's
environment) and run Part A there as well. Never run benchmarks from `/mnt/c/...` (that is NTFS and slow):

```bash
$ git clone https://github.com/<github-user>/<repo>.git ~/mirage-mesh
```

(In WSL you may need `gh auth login` or a personal access token for a private repo.)

**Line endings.** The repo's `.gitattributes` forces LF endings for all text files, which the guest scripts need.
Do not convert them. If you ever see `^M` or `\r` errors, see section 7.

**Vagrant must run from `C:\lab\mirage-mesh` (a normal Windows path), never from a `\\wsl$` path.**

To update later: `git pull` in the clone.

---

## 4. Part A: code, tests, harness (any OS, no VMs)

Run these from the repo root (`C:\lab\mirage-mesh` or `~/mirage-mesh`). Every command is given for PowerShell and
bash. The commands call the venv's Python by path, so you do **not** need to activate the venv and PowerShell's
execution policy never matters.

### A1. Install uv

```powershell
PS> powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```
```bash
$ curl -LsSf https://astral.sh/uv/install.sh | sh
```
Open a **new** shell, then check `uv --version`. If it is not found, add it for this shell:
PowerShell `$env:Path = "$HOME\.local\bin;$env:Path"`; bash `export PATH="$HOME/.local/bin:$PATH"`.

**Expected result:** `uv --version` prints a version.
**If it fails:** section 7.8 (Part A problems).

### A2. Install Python 3.14 and create the venv

```powershell
PS> uv python install 3.14
PS> uv venv --python 3.14 .venv
```
```bash
$ uv python install 3.14
$ uv venv --python 3.14 .venv
```

**Expected result:** `.venv` exists; `.\.venv\Scripts\python --version` (PowerShell) or `.venv/bin/python --version`
(bash) prints `Python 3.14.x`.
**If it fails:** section 7.8 ("Python version"). If your uv is too old to know 3.14, update it (re-run the installer).

### A3. Install the package with the extras

The extras in `pyproject.toml` are: `dev` (pytest, hypothesis, ruff, mypy, jsonschema), `decoy` (Flask, gunicorn: the
software decoy, also needed by the tests and harness) and `lab` (paramiko: only for the Part B attacker script).
Install `dev` and `decoy` for Part A; add `lab` for Part B.

```powershell
PS> uv pip install -e ".[dev,decoy]"
```
```bash
$ uv pip install -e ".[dev,decoy]"
```

**Expected result:** it ends by listing the installed packages (`mirage-mesh`, `flask`, `pytest`, `ruff`, `mypy`, ...).
**If it fails:** section 7.8.

### A4. Lint, type-check, test

```powershell
PS> .\.venv\Scripts\python -m ruff check .
PS> .\.venv\Scripts\python -m mypy
PS> .\.venv\Scripts\python -m pytest -q
```
```bash
$ .venv/bin/python -m ruff check .
$ .venv/bin/python -m mypy
$ .venv/bin/python -m pytest -q
```

**Expected result:**
```
All checks passed!
Success: no issues found in 39 source files
no failures: 276 passed once captured lab logs are present
```
On a fresh clone the 3 captured-log tests skip by design: they wait for files produced by
the live lab (Part B). On a machine without `bash` a few more tests may skip (the shell-syntax checks); there should be
no failures. pytest writes temporary files to `.pytest_tmp/` inside the repo.
**If it fails:** if flask is missing you installed `.[dev]` only: run A3 again. Otherwise section 7.8.

### A5. Run the evaluation harness (and the benchmarks)

One command measures E1-E8 and E10, including the throughput benchmarks (runs of 2,000 / 2,000 / 10,000 events plus
an extension run), repeats the latency measurement 3 times, and runs the test suite once to record the counts:

```powershell
PS> .\.venv\Scripts\python scripts\run_eval.py --repeats 3
```
```bash
$ .venv/bin/python scripts/run_eval.py --repeats 3
```
Flags: `--repeats N` (default 3), `--skip-tests` (do not re-run pytest), `--also <results.json> ...` (add other
machines' results beside yours), `--snapshot <path>` (also write the report to that path; do **not** point it at
`docs/reproduction.md`, which holds the author's published numbers).

**Expected result:** it prints one line, the output folder `results/<YYYYMMDD-HHMMSS>`. Duration depends on your storage
because the emit stage calls fsync once per event: about 15 seconds on a RAM-backed Linux `/tmp`, about 2.5 minutes on
Windows NTFS (with `--skip-tests`; add the test run's ~10-40 s otherwise).
**If it fails:** section 7.8.

### A6. fsync diagnostic (optional, explains the latency/throughput rows)

The paper's emitter fsyncs every event; its speed depends on your storage. The probe times 2,000 appends in three
cases: repo directory with fsync, a second directory with fsync (RAM-backed on Linux), repo directory without fsync.

```powershell
PS> .\.venv\Scripts\python scripts\fsync_probe.py --repo-dir results\probe --shm "$env:TEMP" --out results\fsync_probe.json
```
```bash
$ .venv/bin/python scripts/fsync_probe.py --repo-dir results/probe --shm /dev/shm --out results/fsync_probe.json
```
(On Windows there is no `/dev/shm`; always pass `--shm` a real folder as above, never leave the default, and read case
`b_tmpfs_fsync` as "second folder", not tmpfs.)

**Expected result:** three lines `a_repo_dir_fsync`, `b_tmpfs_fsync`, `c_repo_dir_no_fsync` with mean and p95 in
microseconds, and `results/fsync_probe.json`. The first is typically far slower than the others on ordinary disks.

### A7. Rebuild the report

`run_eval.py` already writes `results/<timestamp>/report.md`. To rebuild a report from stored measurements (no
re-measuring), optionally including the probe and other machines' results:

```powershell
PS> .\.venv\Scripts\python scripts\rebuild_report.py results\<timestamp>\results.json --probe results\fsync_probe.json --out results\<timestamp>\report_with_probe.md
```
```bash
$ .venv/bin/python scripts/rebuild_report.py results/<timestamp>/results.json --probe results/fsync_probe.json --out results/<timestamp>/report_with_probe.md
```
Replace `<timestamp>` with the folder printed by A5. To compare with the author's measurements add
`--also docs/data/results_wsl2_ext4.json`. The author's own run is committed as `docs/reproduction.md` (built from
`docs/data/results_wsl2_ext4.json` and `docs/data/results_windows_ntfs.json`).

`scripts/gen_kb_doc.py` regenerates `docs/knowledge_base.md` from the knowledge base; you normally do not need it.

### A8. Where outputs land and how to read the summary

| Output | Location |
|---|---|
| Per-run measurements, benchmark data, environment record | `results/<timestamp>/` (`results.json`, `run0/`...`runN/`, `bench/`) |
| Your report | `results/<timestamp>/report.md` (and `report_with_probe.md` if you ran A7) |
| fsync probe | `results/fsync_probe.json` |
| The author's published report | `docs/reproduction.md` |

`results/` is git-ignored: your measurements stay local.

Open `report.md` and read the **Summary** table. Columns: Exp. (E1-E10), Claim, Paper, Ours, Status, Note.

| Row | What to expect on any machine | Status |
|---|---|---|
| E1-E4 | 171/171 rule matches, 79/79 critical escalations, 171/171 round trips, 0/1,050 false positives | `Reproduced` (harness corpora) |
| E5, E6 | 4 layers / 7 stages / 8 techniques; ID 0.732; DEM 0.945-0.946 | `Reproduced (corpus property)` |
| E7, E8 | latency / throughput: **measure your storage and CPU, not the code**. The paper's 4.92 ms and 216-219 events/s were measured on WSL2 with an ext4 virtual disk. Fresh-clone examples: 0.78 ms and about 2,300-2,400 events/s on a RAM-backed `/tmp`; the author's ext4 run was 5.08 ms and about 225 events/s | `Not reproduced`; `Not reproduced, attributed to hardware` once the probe is included (A7) |
| E10 | source-line counts: 517 / 67, as in the paper | `Reproduced` |

Part A runs on the harness corpora (see the report's "Harness inputs" note); E9 (live
latency) is measured in Part B, not in Part A.

**Where you clone matters for E7/E8.** `/tmp` on many Linux systems is RAM-backed, which makes fsync nearly free (the
probe in A6 shows it). For numbers comparable with the author's, run from a real disk (the WSL home directory, not
`/mnt/c`). Python patch versions also differ (the paper used 3.14.4; a current uv installs a newer 3.14.x); E1-E6 and
E10 do not depend on it.

**Tested status of Part A.** See the note at the top: bash A1-A7 and PowerShell A2-A7 were run as written on fresh
clones, giving `All checks passed!`, `Success: no issues found in 39 source files`, `267 passed, 5 skipped` on both at the time (before T15 added the active-response fixtures and captured-log tests).

---

## 5. Part B: the live lab (Windows 11 + VirtualBox + Vagrant)

**Untested until a real lab run.** Design, addresses and pinned versions: `docs/lab_setup.md` sections 1-2.
Network: new host-only network `192.168.60.0/24` (host .1, Wazuh VM .10, decoy VM .11). It never touches any other VM
or network; VM names are fixed to `mirage-wazuh` and `mirage-decoy`.

Run everything from `C:\lab\mirage-mesh` in **PowerShell**. Complete Part A steps A1-A3 first, but install the extras
as `".[dev,decoy,lab]"` (the `lab` extra adds paramiko for the attacker script):

```powershell
PS> uv pip install -e ".[dev,decoy,lab]"
```

### B1. Install VirtualBox, Vagrant and OpenSSH

Install VirtualBox 7.2.x and Vagrant 2.4.9 from the links in section 2, and the OpenSSH client if missing. Open a
**new** PowerShell and check:

```powershell
PS> vagrant --version
PS> ssh -V
```
**Expected result:** `Vagrant 2.4.9` and an OpenSSH version. VirtualBox's own tool lives at
`C:\Program Files\Oracle\VirtualBox\VBoxManage.exe` (it is not on PATH; the lab scripts use the full path, override with
`$env:VBOXMANAGE`).
**If it fails:** reinstall; open a new shell so PATH refreshes.

### B2. Create the lab SSH key (for the benign admin user)

```powershell
PS> New-Item -ItemType Directory C:\lab\keys -Force | Out-Null
PS> ssh-keygen -t ed25519 -f C:\lab\keys\lab_admin -N '""'
```
**Expected result:** `C:\lab\keys\lab_admin` and `C:\lab\keys\lab_admin.pub` exist. This key is for this lab only; never
reuse a key you use anywhere else, and never commit it. (If SSH later says the key permissions are "too open", see the **Other** item in section 7.)
**If it fails:** `ssh-keygen` missing -> install the OpenSSH client (B1).

### B3. Free memory and run the pre-flight (read-only)

```powershell
PS> wsl --shutdown
PS> cd C:\lab\mirage-mesh
PS> powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-preflight.ps1
```
**Expected result:** `PASS` lines for Vagrant >= 2.4.9, `VBoxManage` found, free RAM >= 5 GB, WSL VM not running, not
inside `\\wsl$`, lab public key present, ending with `pre-flight OK`. It also lists your existing host-only networks;
make sure none already uses `192.168.60.x`.
**If it fails:** close memory-heavy apps and rerun; fix whatever `FAIL` line names.

### B4. Bring the VMs up (Wazuh first, then the decoy)

```powershell
PS> vagrant up mirage-wazuh
PS> vagrant ssh mirage-wazuh -c "sudo systemctl is-active wazuh-manager; dpkg-query -W wazuh-manager"
PS> vagrant up mirage-decoy
PS> vagrant ssh mirage-wazuh -c "sudo /var/ossec/bin/agent_control -l"
PS> vagrant ssh mirage-decoy -c "sudo verify-decoy.sh"
PS> powershell -ExecutionPolicy Bypass -File scripts\lab_collect.ps1 -Stage pre
```
The first `vagrant up` downloads the box (`bento/ubuntu-24.04` 202510.26.0) and takes a long time. VirtualBox may ask
for administrator approval to create the host-only network: allow it.

Optional: demo profile instead (never for experiments): `$env:MM_WAZUH_PROFILE='full'; vagrant up mirage-wazuh`.
If the manager needs more memory: `$env:MM_WAZUH_RAM='4096'` before `vagrant up`.

**Expected result:**
- `active` and `wazuh-manager 4.14.11-1` from the first `ssh`.
- `agent_control -l` lists the decoy agent as **Active**.
- `verify-decoy.sh` prints `PASS` for every line (no `HARDENED` lines yet; it notes sshd is still on 22).
- `lab_collect.ps1 -Stage pre` writes `agent_control.pre.txt` and `verify-decoy.pre.txt` to `C:\lab\collect`.

**If it fails:** hangs at "Waiting for machine to boot" -> [boot hang](#ts-boot); agent not Active -> [agent](#ts-agent);
a provisioning script error -> send the full `vagrant up` output to the maintainer.

### B5. Snapshot, harden, isolate

```powershell
PS> powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-snapshot.ps1 take provisioned
PS> vagrant provision mirage-decoy --provision-with harden
PS> Start-Sleep 20
PS> powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-ssh.ps1 decoy "sudo verify-decoy.sh"
PS> powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-isolate.ps1 all
PS> powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-snapshot.ps1 take isolated
```
What hardening does: real sshd moves to port 2200 on the decoy's host-only IP only, with `AllowUsers backup-admin alice`
(`alice` key-only, `backup-admin` password-only, no sudo); port 22 is redirected to the Cowrie honeypot. `lab-isolate`
unplugs the VMs' NAT adapters (`VBoxManage controlvm <vm> setlinkstate1 off`), leaving only the host-only network.
`lab-connect.ps1` plugs NAT back in (for apt/pip), then run `lab-isolate.ps1` again.

**After this step `vagrant ssh`, `vagrant provision` and `vagrant halt` no longer work on the decoy.** Use
`lab-ssh.ps1`, `lab-snapshot.ps1` and `VBoxManage controlvm mirage-decoy acpipowerbutton`. **Never run
`vagrant provision` on the decoy after hardening** (see [re-provisioning](#ts-reprovision) and section 8).

**Expected result:** the post-hardening `verify-decoy.sh` is all `PASS`, now including the `HARDENED:` lines
(sshd on 2200 only on the host-only IP, AllowUsers exactly `backup-admin` + `alice`, alice key-only, backup-admin
password-only/no keys/not in sudoers, redirect 22 -> 2222). Snapshots `provisioned` and `isolated` exist
(`lab-snapshot.ps1 list x decoy`).
**If it fails:** a `FAIL` line names the broken property; do not continue to B6. Restore `provisioned` (section 8).

### B6. Wazuh contract checks (correctness, not timing)

```powershell
PS> .\.venv\Scripts\python scripts\lab_contract.py export --out results\contract_events.jsonl
PS> $k = ".vagrant\machines\mirage-wazuh\virtualbox\private_key"
PS> scp -o StrictHostKeyChecking=accept-new -i $k results\contract_events.jsonl vagrant@192.168.60.10:/tmp/
PS> powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-ssh.ps1 wazuh "sudo python3 /usr/local/bin/wazuh_logtest.py /tmp/contract_events.jsonl /tmp/logtest.jsonl --probe"
```
**Expected result of the probe:** one JSON reply from Wazuh's logtest for the first event, showing a matched rule
(100200-100210). **Read it before continuing.** The request layout this script sends was verified on Wazuh 4.14.11 in the T15 lab
(probe reply: `"error": 0`, decoder `json`, rule 100201).
**If it fails:** an error about the request, or no rule -> [logtest probe errors](#ts-logtest). Stop here and send the
output to the maintainer; do not edit results by hand.

If the probe shows a rule, run the full set and compare:

```powershell
PS> powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-ssh.ps1 wazuh "sudo python3 /usr/local/bin/wazuh_logtest.py /tmp/contract_events.jsonl /tmp/logtest.jsonl"
PS> scp -o StrictHostKeyChecking=accept-new -i $k vagrant@192.168.60.10:/tmp/logtest.jsonl results\logtest.jsonl
PS> .\.venv\Scripts\python scripts\lab_contract.py compare --events results\contract_events.jsonl --logtest results\logtest.jsonl
```
**Expected result:** `lab_contract.py compare` prints a JSON summary (events, how many logtest answered, how many
real rules equal the Python evaluator's deepest rule, and the critical-event counts) and writes
`docs/data/lab_contract.json`. 171 events are checked. Disagreements are *findings*, not errors: they are listed as
`MISMATCH` lines. The critical-event counters record whether rule 100210 alone alerts and whether the per-layer MITRE
tags survive (the paper's design risk R7).
**If it fails:** `export` fails -> section 7.8 (venv missing flask: redo A3); logtest output is not 171 lines -> [logtest](#ts-logtest).

### B7. Capture one real active-response message

```powershell
PS> curl.exe -s http://192.168.60.11:8080/admin | Out-Null
PS> Start-Sleep 10
PS> powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-ssh.ps1 decoy "ls -l /var/log/mirage-mesh/ar-capture/"
PS> scp -o StrictHostKeyChecking=accept-new -i C:\lab\keys\lab_admin -P 2200 "alice@192.168.60.11:/var/log/mirage-mesh/ar-capture/*.json" tests\fixtures\wazuh\
PS> .\.venv\Scripts\python -m pytest tests\pipeline\test_ar_contract.py -q
```
**Expected result:** `ls` shows at least one `<number>.json`; the files are copied to `tests\fixtures\wazuh\`; the
contract test now runs instead of skipping (`N passed`).
**If it fails:** empty `ar-capture/` -> [no AR message](#ts-ar). Open the fixture and read it before committing it: it
holds the lab agent name and lab IPs only.

### B8. Attack replay and benign activity

The script replays the 12 attack sessions (171 observations) and benign activity from the Windows host over the host-only
network, and writes an action log. Smoke test first:

```powershell
PS> .\.venv\Scripts\python scripts\lab_attack.py --decoy 192.168.60.11 --dry-run
PS> .\.venv\Scripts\python scripts\lab_attack.py --decoy 192.168.60.11 --key C:\lab\keys\lab_admin --only benign --benign-per-category 1
```
Then the full replay:
```powershell
PS> .\.venv\Scripts\python scripts\lab_attack.py --decoy 192.168.60.11 --key C:\lab\keys\lab_admin --payload-bind 192.168.60.1
```
Optional firewall rule for the payload server (the `wget` step will still be blocked by Cowrie, see below); run in an
**Administrator** PowerShell after the host-only adapter exists, replacing `#N` with the alias that
`Get-NetAdapter` shows for the 192.168.60.1 adapter:
```powershell
PS> New-NetFirewallRule -DisplayName "mirage-lab payload" -Direction Inbound -Protocol TCP -LocalPort 8000 -RemoteAddress 192.168.60.0/24 -InterfaceAlias "VirtualBox Host-Only Network #N" -Action Allow
```
**Expected result:** the dry run prints `N steps written to ...results\lab_actions.jsonl` with 171 attack steps and
`outcome` `dry-run`. The live run prints the same count with real outcomes (login results, HTTP codes, command output).
The 6 file-download observations are **expected to produce no live event**: Cowrie 3.1.11 refuses `wget` to private
addresses (`docs/known_differences.md` #9). Live kill-chain coverage is therefore expected to be **6/7** (no delivery
stage), while the harness covers 7/7.
**If it fails:** `error:` outcomes with timeouts -> check you are using the host-only IP, the decoy is running, and
`lab-ssh.ps1 decoy "echo ok"` works. Paramiko missing -> `uv pip install -e ".[lab]"`.

### B9. Collect the evidence

```powershell
PS> powershell -ExecutionPolicy Bypass -File scripts\lab_collect.ps1 -Stage post
PS> .\.venv\Scripts\python -m pytest -q
```
**Expected result:** `C:\lab\collect` (default; `-Out` changes it) holds all evidence files (list in section 6), and the
real redacted logs are written to `corpora\samples\authlog\captured\auth.log`, `corpora\samples\auditd\captured\audit.log`
and `corpora\samples\cowrie\captured\cowrie.json`. Re-running pytest now **runs** the captured-sample tests (the
skipped count drops from 5 to 2, or to 0 once you also capture an AR fixture in B7).
**If it fails:** any `vagrant`/`ssh` error inside the script -> run that single command by hand (they are in the script)
and send the maintainer the output. If a captured-sample test fails, send the failing line (after redaction) to the
maintainer: real logs differing from the fixtures written from the documented formats is exactly what this step is meant to find.

**Review everything the collector wrote before you commit or share it.** The redactor strips private-key blocks,
password/secret/token values and the lab-only passwords, but you are responsible for the last look.

---

## 6. Outputs checklist

Part A (any machine):

| File | Where | Success looks like |
|---|---|---|
| Lint / types / tests | terminal | `All checks passed!`, `Success: no issues found in 39 source files`, no failures (276 passed with captured lab logs present) |
| Run folder | `results/<timestamp>/` | contains `results.json`, `report.md`, `run0/`..., `bench/` |
| Report | `results/<timestamp>/report.md` | Summary table: E1-E4 `Reproduced`, E5-E6 `Reproduced (corpus property)`, E7/E8 hardware-dependent, E10 `Reproduced` |
| fsync probe | `results/fsync_probe.json` | three cases with mean/p95 in microseconds |

Part B (live lab, untested until a real run):

| File | Where | Success looks like |
|---|---|---|
| Pre-hardening evidence | `C:\lab\collect\agent_control.pre.txt`, `verify-decoy.pre.txt` | decoy agent Active; every check PASS |
| Post-hardening evidence | `C:\lab\collect\agent_control.post.txt`, `verify-decoy.post.txt`, `sshd-effective.txt` | agent Active; all PASS incl. HARDENED lines; sshd Port 2200, one ListenAddress, AllowUsers `backup-admin alice` |
| Logtest probe | `C:\lab\collect\logtest-probe.txt` | a reply showing a Mirage Mesh rule id |
| Contract result | `docs/data/lab_contract.json` (also copied to `C:\lab\collect\`) | `summary` with `events: 171`; mismatches, if any, listed in `rows` |
| Captured AR message(s) | `tests\fixtures\wazuh\*.json` and `C:\lab\collect\ar-message-*.json` | JSON with `command`, `parameters.alert.data.mirage_mesh` |
| Action log | `results\lab_actions.jsonl` | one line per replayed step: `outcome`, `t_start`, `t_end`, label "VirtualBox on WSL2 hypervisor" |
| Captured real logs | `corpora\samples\{authlog,auditd,cowrie}\captured\` | redacted, non-empty; adapter tests on them pass |
| Service logs and versions | `C:\lab\collect\decoy-*.txt`, `wazuh-*.txt`, `versions.txt` | no errors; versions show wazuh 4.14.11-1, Vagrant 2.4.9, your VirtualBox |
| Snapshots | VirtualBox | `provisioned` and `isolated` for both VMs |

---

## 7. Troubleshooting

### Lab problems (Part B)

General: run `scripts\lab_collect.ps1` and send the folder to the maintainer. Paths below are on the VM unless marked PS. Commands marked
(from memory) are standard Wazuh/VirtualBox tooling that I did not verify against fetched pages.

<a id="ts-boot"></a>
**`vagrant up` hangs at "Waiting for machine to boot"** (VirtualBox with a WSL2/Hyper-V/Windows Hypervisor Platform backend is slow, and can stall)
1. Wait the full `boot_timeout` (600 s in the Vagrantfile). A first boot after the box import is the slowest.
2. `wsl --shutdown`, close memory-heavy apps, retry. Check free RAM with `lab-preflight.ps1`.
3. PS: `vagrant halt mirage-wazuh -f` (or `VBoxManage controlvm mirage-wazuh poweroff`, lab VMs only), then `vagrant up --debug 2>&1 | Tee-Object up.log`.
4. Look at the VM log: `%USERPROFILE%\VirtualBox VMs\<vm>\Logs\VBox.log` (search for `NEM`, `VERR_`, `Guru`). Send the maintainer the last ~100 lines and `up.log`; do not change Windows hypervisor settings on your own.
5. `VBoxManage showvminfo mirage-wazuh --machinereadable | findstr VMState` shows whether the VM is running while Vagrant still waits (SSH not reachable yet vs VM not started).
6. As a diagnostic only, try 1 vCPU (edit `vb.cpus`); record it, because it changes every timing.

<a id="ts-agent"></a>
**Agent is not "Active" in `agent_control -l`**
1. Decoy: `sudo systemctl status wazuh-agent`; `sudo tail -n 50 /var/ossec/logs/ossec.log` (look for enrollment / connection errors).
2. Reachability decoy -> manager over the host-only net: `ping -c2 192.168.60.10`; `nc -vz 192.168.60.10 1514` and `1515` (ports from Wazuh's architecture page, summary).
3. Manager: `sudo systemctl status wazuh-manager`; `sudo tail -n 80 /var/ossec/logs/ossec.log`; `sudo ss -ltn | grep -E '1514|1515'`.
4. Agent enrolled before the manager was ready: on the decoy, `sudo systemctl restart wazuh-agent`; if still pending, re-enrol with `sudo /var/ossec/bin/agent-auth -m 192.168.60.10` (from memory; check `ls /var/ossec/bin`) then restart the agent.
5. Clock skew or an old agent record: `date` on both VMs; `sudo /var/ossec/bin/manage_agents -l` on the manager (from memory).

<a id="ts-logtest"></a>
**`wazuh_logtest.py --probe` errors**
* `FileNotFoundError` / connection refused on `/var/ossec/queue/sockets/logtest`: the manager is not running or logtest is disabled (`<rule_test><enabled>` in ossec.conf, summary of the testing page). `sudo ls -l /var/ossec/queue/sockets/`.
* `PermissionError`: run with `sudo`.
* An `"error"` field in the JSON reply, or a request-format complaint: check the Wazuh version first (the layout was verified on 4.14.11 in T15). Do not edit results by hand. Send the maintainer the full probe output (`logtest-probe.txt` from `lab_collect.ps1`). Fallback that needs no request format: `sudo /var/ossec/bin/wazuh-logtest`, paste one line from `contract_events.jsonl`, and note the rule it reports.
* Reply shows no rule for any line: rules not loaded. `sudo /var/ossec/bin/wazuh-analysisd -t` (from memory) prints rule-file errors; check `/var/ossec/etc/rules/mirage_mesh_rules.xml` exists and the manager was restarted.
* Timeouts after many lines: the script reuses one session token; if it fails mid-run, rerun the whole file (the output file is rewritten).

<a id="ts-ar"></a>
**No active-response message captured** (`ar-capture/` empty)
Work down the chain; the first step that fails is the culprit.
1. Event written? Decoy: `tail -n 2 /var/log/mirage-mesh/software-fakeadmin-01.jsonl` (after the `curl` in Step 8).
2. Shipped and matched? Manager: `sudo tail -n 3 /var/ossec/logs/alerts/alerts.json` should show a rule in 100200-100210. If not: the agent's `localfile` blocks (`grep mirage-mesh /var/ossec/etc/ossec.conf` on the decoy) and Wazuh `ossec.log` errors on the manager side.
3. Alert present but no AR: the manager's `ossec.conf` must contain `mirage_mesh_handler` (command + active-response) and the manager must have been restarted; the AR config is pushed to the agent (`/var/ossec/etc/shared/ar.conf` on the agent, from memory). `rules_group` partial matching is unverified: try the exact group name with a trailing comma (`mirage_mesh,`) as a diagnostic and report it.
4. AR triggered but the script failed: decoy `sudo tail -n 60 /var/ossec/logs/active-responses.log`; `ls -l /var/ossec/active-response/bin/mirage_mesh_handler` (must be `-rwxr-x--- root wazuh`).
5. Run the wrapper by hand with a fixture-shaped message: `echo '{}' | sudo /var/ossec/active-response/bin/mirage_mesh_handler` creates a capture file (invalid content is dropped by the pipeline, which is fine for this plumbing test; delete that file so it is not mistaken for a real capture).
6. Handler ran but nothing notified: `sudo tail /var/log/mirage-mesh/orchestration.log /var/log/mirage-mesh/notifications.log`.

**Other**: `Permissions for 'C:\lab\keys\lab_admin' are too open` -> `icacls C:\lab\keys\lab_admin /inheritance:r /grant:r "$($env:USERNAME):(R)"`. `Connection refused` on the decoy port 2200 before hardening is expected (sshd is still on 22; use `lab-ssh.ps1 decoy -Pre ...`).

### 7.8 Part A problems

**Python version.** `uv python install 3.14` says no such version: your uv is older than 3.14 support; update uv (re-run
the A1 installer) and retry, or use `3.12`/`3.13` (the project requires >= 3.12; results are the same, but the paper used
3.14). `uv venv` complains the version is not installed: run `uv python install 3.14` first, or `uv python list 3.14`.

**Venv activation / command not found.** You do not need to activate: always call `.\.venv\Scripts\python` (PowerShell)
or `.venv/bin/python` (bash). If you want to activate: bash `source .venv/bin/activate`; PowerShell
`.\.venv\Scripts\Activate.ps1`.

**PowerShell execution policy.** "running scripts is disabled on this system": run scripts as
`powershell -ExecutionPolicy Bypass -File <script>` (as every command in this guide does). For activation only:
`Set-ExecutionPolicy -Scope Process Bypass` in that window. Do not change the machine-wide policy.

**`uv` not found after install.** Open a new shell, or add `~/.local/bin` (`$HOME\.local\bin` on Windows) to PATH for this
session (A1).

**Line endings (`^M`, `\r: command not found`, or "bad interpreter").** A file was checked out with CRLF. The repo's
`.gitattributes` prevents this on a normal clone. Fix: `git config core.autocrlf false`, then
`git rm --cached -r . && git reset --hard` (this discards uncommitted changes: commit or stash first), or re-clone.
Never edit the deploy scripts in an editor that saves CRLF.

**`ModuleNotFoundError: flask`** or tests under `tests/security` failing: you installed `.[dev]` only. Run
`uv pip install -e ".[dev,decoy]"`.

**pytest cannot write temp files.** Tests use `.pytest_tmp/` inside the repo; make sure the repo folder is writable and
not in a synced/read-only location.

**Benchmarks look very slow (E7/E8).** The fsync-per-event emitter is slow on some disks and on WSL's `/mnt/c`. Run the
probe (A6); to match the paper's environment run from a native Linux filesystem (WSL home, not `/mnt/c`). This is a
measurement, not a bug.

**`scripts/fsync_probe.py` creates a stray `C:\dev\shm` folder (Windows).** You left `--shm` at its Linux default; pass
`--shm "$env:TEMP"` as in A6 and delete the stray folder.

---

## 8. Reset and cleanup

All commands below touch **only** `mirage-wazuh` and `mirage-decoy`.

**Restore a snapshot** (loses everything done since that snapshot):
```powershell
PS> powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-snapshot.ps1 list x all
PS> powershell -ExecutionPolicy Bypass -File deploy\lab\windows\lab-snapshot.ps1 restore isolated all
PS> & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" startvm mirage-wazuh --type headless
PS> & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" startvm mirage-decoy --type headless
```
`restore` powers the VM off first and leaves it stopped; start it as shown. A snapshot taken while NAT was unplugged
restores with NAT unplugged. Use `restore provisioned decoy` to go back to before hardening.

**Re-provisioning rule.** To change anything installed on the decoy: restore the **`provisioned`** snapshot first, start
the VM, `lab-connect.ps1 decoy` if NAT is off, run `vagrant provision mirage-decoy`, verify (`verify-decoy.sh`), then
`vagrant provision mirage-decoy --provision-with harden`, `lab-isolate.ps1`, and take a new `isolated` snapshot.
**Never run `vagrant provision` (or `vagrant up --provision`, `vagrant reload --provision`) on the decoy after
hardening**: Vagrant cannot connect (sshd moved to 2200, `vagrant` user denied, NAT unplugged).

**Shut down:** `VBoxManage controlvm mirage-decoy acpipowerbutton` (the decoy), `vagrant halt mirage-wazuh` (the Wazuh VM;
`vagrant halt` works on it because its SSH is unchanged).

**Destroy the lab** (deletes both VMs and their disks):
```powershell
PS> vagrant destroy mirage-decoy mirage-wazuh
```
Do not use `vagrant global-status` to delete anything. Optionally remove the downloaded box:
`vagrant box remove bento/ubuntu-24.04 --box-version 202510.26.0`.

**Remove the lab host-only network** (only after destroying both VMs). First list the networks and find the one with
IP `192.168.60.1`:
```powershell
PS> & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" list hostonlyifs
PS> & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" hostonlyif remove "<name of the 192.168.60.1 interface>"
```
Check the name and IP twice: never remove an interface that has another address. (On VirtualBox 7 the interface may
instead appear under `list hostonlynets`; the same care applies. This exact removal command was not run by the author.)

**Clean Part A:** delete `.venv`, `.pytest_tmp`, `results\` (all git-ignored).
**Clean the host:** delete `C:\lab\keys` (the lab key), `C:\lab\collect`, and `C:\lab\mirage-mesh` if you no longer need them.

---

## 9. Safety rules

- **Lab only.** The decoys are deliberately vulnerable. Run them only inside this isolated lab, on a machine you own.
- **Isolated network.** The VMs use only the host-only network `192.168.60.0/24`. Do **not** switch their adapters to
  bridged, do **not** forward or expose any port to your LAN or the internet, and keep NAT unplugged (`lab-isolate`)
  after provisioning. Do not point the attacker script at any address except the lab decoy.
- **Fake values only.** The honeytoken is AWS's documented example credentials plus a "FAKE" marker; the decoy account
  and Cowrie passwords are intentionally weak lab-only values. Never put real credentials into any lab file.
- **Do not reuse the lab key.** `C:\lab\keys\lab_admin` is for this lab only. Never commit keys, `.vagrant/`, `results/`
  or `C:\lab\collect`.
- **Review captured samples before committing them.** Files under `corpora/samples/*/captured/` are real lab logs
  (redacted by the collector, but check): they contain lab IPs, user names and attacker input. Commit them only after
  reading them.
- **Do not change the research method.** The paper's algorithms, schema, severities, rule IDs and equations are fixed
  (`CLAUDE.md`); anything beyond the paper is labelled EXTENSION.
- **Report numbers honestly.** Show measured numbers next to the paper's, never instead of them, and label lab timings
  "VirtualBox on WSL2 hypervisor".

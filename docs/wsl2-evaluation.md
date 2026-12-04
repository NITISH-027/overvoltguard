# OverVolt Guard: WSL2 verification procedure (Windows 11 laptop)

Status of every claim in this document: REASONED or UNVERIFIED until you send me the output of the script. No WSL2 test has been run by me. My build machine is native Linux, not WSL2. Nothing here counts as WSL2 validation yet.

Labels used by the script and in this document:
- PASS: the check ran on your machine and the property held.
- FAIL: the check ran and the property did not hold. A FAIL is a finding, not a script error.
- NOT RUN: the check did not run. The reason is printed.
- UNVERIFIED: this script cannot establish the property (for example independence of an observer).
- INFO: a fact was recorded, no verdict. You still need to read it.

Native Windows stays outside the security guarantee. Linux x86_64 stays the reference platform.

## 1. Prerequisites and setup

Setup changes your machine (installing Ubuntu, packages). The verification script itself changes nothing outside ~/ovg-wsl2-scratch (see section 4).

Run in Windows PowerShell:
```
wsl --status
wsl --install -d Ubuntu-22.04
wsl -l -v
wsl --version
```
Expected: `wsl -l -v` lists Ubuntu-22.04 with VERSION 2. If the install asks for a restart, restart and open "Ubuntu 22.04" from the Start menu to create your Linux user. Use 22.04 because it ships Python 3.10, the version the build was tested on. (24.04 ships Python 3.12: not tested, do not use for this run.)

Run inside Ubuntu (these are the only commands that change the system; each is a normal package install):
```
sudo apt update
sudo apt install -y python3 python3-pip unzip
python3 -m pip install --user cryptography
python3 --version
python3 -c "import cryptography; print(cryptography.__version__)"
```
Expected: Python 3.10.x, a cryptography version number.

Optional, only if you want the packet-capture check later: `sudo apt install -y tcpdump`

## 2. Where the repository must live

Inside Ubuntu's own ext4 filesystem, in your home directory: `~/ovg/overvolt-guard`. Never under /mnt/c (that is the Windows drive, a different filesystem with different symlink, permission and locking behaviour).

Copy the ZIP I send you into Ubuntu, then work only on the ext4 copy. Replace YOURNAME with your Windows user name:
```
mkdir -p ~/ovg
cp /mnt/c/Users/YOURNAME/Downloads/overvolt-guard-m2.zip ~/ovg/
cd ~/ovg
sha256sum overvolt-guard-m2.zip
unzip -q overvolt-guard-m2.zip
cd ~/ovg/overvolt-guard
pwd
stat -f -c %T .
```
Expected: sha256sum equals the hash in my chat message. `pwd` prints /home/<you>/ovg/overvolt-guard. `stat -f -c %T .` prints `ext2/ext3` (that is how ext4 is reported). If it prints anything else, stop and tell me.

## 3. Run the verification

```
cd ~/ovg/overvolt-guard
python3 tools/wsl2_verify.py
```
It takes under a minute. It prints one line per check and writes the report to ~/ovg-wsl2-scratch/ovg-wsl2-report.txt.

Optional extra checks, each off by default because each touches something outside the scratch folder:
```
python3 tools/wsl2_verify.py --capture
python3 tools/wsl2_verify.py --windows
```
--capture runs a read-only tcpdump on the loopback interface with sudo. --windows writes and deletes one temporary file under /mnt/c/Users/Public and calls powershell.exe to read the Windows clock. Skip both if you prefer. The checks then read NOT RUN, which is honest.

## 4. What the script does and does not change

It does not modify the repository, system configuration, firewall, WSL settings, Windows settings or any security setting. It does not use sudo unless you pass --capture. It sends nothing over the network. It does not need real credentials; keys in the tests are generated DEV keys that exist only in memory.
It writes only under ~/ovg-wsl2-scratch (temporary test folders that it deletes, the report, and the unit test output). It runs Python with bytecode writing off so no __pycache__ appears in the repository. You can check afterwards:
```
cd ~/ovg/overvolt-guard
find . -newer ~/ovg/overvolt-guard-m2.zip -type f | head
```
Expected: no output.

## 5. Manual steps the script cannot do

W-NET (independent network observation, UNVERIFIED until you do it). The script can only watch from inside the same VM, which is not independent. To get a Windows-side observer: install Wireshark on Windows, start a capture on the "vEthernet (WSL)" adapter, then in Ubuntu run
```
cd ~/ovg/overvolt-guard
PYTHONPATH=src:. python3 -W ignore -m unittest tests.test_m2_http -v
```
The tests talk to a local sink at 127.0.0.1, which stays inside the VM and will NOT appear on the Windows adapter. That is the expected, honest result: loopback traffic is invisible from Windows. Report what you see. A real outbound flow test comes with the reference harness in Milestone 4.

W-DB (host-crash durability). The script tests kill -9 of the writing process only. To test the VM being stopped mid-write, run in Ubuntu:
```
cd ~/ovg-wsl2-scratch
python3 -c "import sqlite3;c=sqlite3.connect('w.db',isolation_level=None);c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA synchronous=FULL');c.execute('CREATE TABLE IF NOT EXISTS t(i INTEGER PRIMARY KEY)');i=0
while True:
    i+=1;c.execute('INSERT INTO t VALUES(?)',(i,));open('last.txt','w').write(str(i))"
```
While it runs, open PowerShell and run `wsl --terminate Ubuntu-22.04`. Then open Ubuntu again and run:
```
cd ~/ovg-wsl2-scratch
cat last.txt
python3 -c "import sqlite3;c=sqlite3.connect('w.db');print(c.execute('select count(*),max(i) from t').fetchone(), c.execute('pragma integrity_check').fetchone())"
```
Expected: integrity_check prints ok and max(i) is at least the number in last.txt minus 1 (last.txt is written after the commit and is not itself synced, so it can lag either way by one). A full Windows power loss cannot be tested this way and stays UNVERIFIED. Delete the files after: `rm -f ~/ovg-wsl2-scratch/w.db* ~/ovg-wsl2-scratch/last.txt`

## 6. Expected output per check

On a correct WSL2 + ext4 setup I expect these. If your result differs, that is information, send it.

| ID | What it tests | Expected on your machine |
|---|---|---|
| ENV-01 | kernel string | contains microsoft-standard-WSL2 (INFO) |
| ENV-02 | running under WSL | PASS |
| ENV-03 | WSL version | INFO |
| ENV-04 | repo on ext4 | PASS, type ext2/ext3 |
| ENV-05 to 08 | versions, uid, init | INFO, python 3.10.x |
| ENV-06, 07 | cryptography present, python >= 3.10 | INFO, PASS |
| UT-ALL | the full unit test suite (about 110 tests) | PASS, "OK" |
| FS-01 | dirfd-relative walk and open | PASS |
| FS-02 | final symlink refused by O_NOFOLLOW | PASS (errno 40) |
| FS-03 | mid-path symlink refused | PASS (errno 40 or 20, both are refusals) |
| FS-04 | handle survives path swap | PASS |
| FS-05 | hard link same inode | PASS |
| FS-06 | case sensitivity | PASS on ext4 |
| FS-07 | mount crossing into /mnt/c detected | PASS (if /mnt/c exists) |
| FS-08 | /mnt/c fs type | INFO (9p or drvfs) |
| FS-09 | temp file mode 0600 | PASS |
| FS-11 | Windows interop | Likely FAIL on a default install: interop is ON by default. That is a real finding. I will give you the exact /etc/wsl.conf change in my reply, I will not make you change it blind |
| PROC-01, 02 | same-user process can read another's memory and environment | INFO. Expected "YES": one Linux user does not isolate processes from each other |
| PROC-03 | child inherits no extra fds | PASS |
| PROC-04, 05 | sudo, sandbox tools | INFO |
| PROC-06, 07 | empty network namespace blocks outbound | PASS, or NOT RUN if user namespaces are off |
| NET-01 to 04 | interfaces, route, mode, resolver | INFO. Default WSL2 is NAT |
| NET-05 | in-VM capture | NOT RUN unless --capture. With it: PASS, but this observer is inside the same VM |
| NET-06 | independent Windows-side observation | UNVERIFIED until W-NET is done |
| DB-01 | WAL and synchronous=FULL | PASS |
| DB-02 | kill -9 mid-write, no committed row lost, integrity ok | PASS |
| DB-03 | second writer blocked, not corrupting | PASS |
| DB-04 | host-crash durability | INFO. UNVERIFIED until W-DB |
| DB-05 | WAL on /mnt/c (contrast) | INFO, only with --windows |
| EV-01 | hash stable on ext4 | PASS |
| EV-02 | hash stable when copied to Windows | NOT RUN unless --windows, then PASS |
| EV-03 | Windows can write the Ubuntu files | UNVERIFIED (a property of the setup, always true) |
| EV-04 | clock drift vs Windows | NOT RUN unless --windows, then PASS if within 2 s |
| EV-05 | tamper detection by the verifier | NOT RUN (the audit chain and verifier are Milestone 3) |
| EV-06 | evidence independence | UNVERIFIED |

## 7. Reporting back to me

Run these and send me the complete text of both outputs (copy from the terminal, do not summarise):
```
cat ~/ovg-wsl2-scratch/ovg-wsl2-report.txt
tail -n 15 ~/ovg-wsl2-scratch/ovg-wsl2-unittest-output.txt
uname -a
```
and from PowerShell:
```
wsl --version
wsl -l -v
```
The last line of the report is report_sha256. Include it. It lets me check the text arrived unchanged. If you also did W-NET or W-DB, send what you saw. If a command failed, send the error text as it appeared.

## 8. Reasoned evaluation of each property (REASONED, not tested on WSL2)

1. dirfd-relative filesystem access. WSL2 runs a real Linux kernel in a VM, so openat with a directory handle and O_NOFOLLOW work on its ext4 disk as on native Linux. Reasoned: preserved on ext4. Not preserved on /mnt/c (a Windows-backed mount with different semantics). Status: REASONED, UNVERIFIED until FS-01 to FS-05 pass on your machine.
2. O_NOFOLLOW and symlink protection. Same reasoning as 1. On /mnt/c symlinks are emulated and not reliable, so no root may live there. REASONED, UNVERIFIED.
3. Filesystem boundary enforcement. My walk compares the device id at each step, so a mount crossing is refused. The Windows drive is the main crossing risk. Separately, Windows and anything with Windows administrator rights can read and write the Ubuntu files through \\wsl$, so the boundary holds against the agent process, not against the host. REASONED, partly UNVERIFIED.
4. Process isolation. Ubuntu on WSL2 normally has one Linux user, and processes of one user can inspect each other. So my components in one user are NOT isolated from each other. Real separation needs one Linux user per zone, which is not built yet. Also, Windows interop (on by default) lets a Linux process start Windows programs, which can break the executor's one-capability rule until it is turned off. My current build runs all zones in one process for testing: that is a stated limit on every M2 result. REASONED, expected to FAIL or INFO on your run, not a guarantee today.
5. Network isolation and independent observation. WSL2 networking is NAT through a Windows virtual switch. A capture inside Ubuntu runs inside the same VM as the guard, so it is not independent. A Windows-side capture on the WSL adapter is a better observer, but it still runs on the same laptop. So at best this is tier H evidence. Tier O needs a different device or network run by a named person (O-4). REASONED, UNVERIFIED.
6. Durable SQLite state. On ext4 inside the VM, SQLite WAL with synchronous=FULL should fsync to the virtual disk. Whether the virtual disk write reaches the physical disk on a power loss depends on Windows and the hardware, and I cannot test that. kill -9 is testable (DB-02). REASONED, partly testable, power loss UNVERIFIED.
7. Evidence integrity. Hashes and signatures work the same. The risk is who can alter the evidence: the Windows host can. So integrity evidence kept on this laptop is tier H, never tier O. The tamper-detection tests wait for the audit chain and verifier (Milestone 3). REASONED, UNVERIFIED.

## 9. What stays NOT RUN until your output arrives

- Every WSL2 verification check above, all of them: ENV, UT-ALL, FS, PROC, NET, DB, EV.
- The whole M2 test set on WSL2 (symlink, hard link, crash and recovery tests, SQLite store tests). They ran on native Linux only.
- The appendix tests that need an observer independent of the guard (T-EXE-xx equivalence by a kernel-level observer, off-host tap), T-FLT power and host faults, T-LIN across several mediator instances, the evidence tests T-CHN, T-WIT, T-EXIT.

No WSL2 claim will be made until I have read your actual output.

# THEIA_E3: notes

Caveats, known gaps, and deliberate omissions. Read these before reporting a missing or wrong label.
Numbers that identify nodes are PIDSMaker `index_id`s; page numbers are those printed in the report.
Report times are US Eastern (EDT); times marked Z are UTC.

## Data caveats

- **Names are not updated on exec.** THEIA keeps a process's path and command from the moment it is
  cloned. The two exploited Firefox main processes of 04-10 (282484, 284406) are therefore recorded as
  `fluxbox`, the program they were cloned from, and the main gtcache process (216310) as `/bin/dash`
  (its command still contains `gtcache`). The `pass_mgr` processes that Firefox clones are recorded as
  `firefox`.
- **Threads are separate subjects.** Each thread is its own process node, linked to its parent by
  CLONE. The in-memory drakon of each exploit is a tree of threads, and several Firefox subjects
  receive attacker data in the same minute, so a process name alone is ambiguous.
- **Hand-identified processes.** For these reasons the exploited processes 282484, 284406 (Firefox) and
  216308 (`pass_mgr`) are identified by hand. Each is the only process that receives from the shellcode
  server in the reported minute; the evidence field of each node gives the details. Their
  compromise_time is the first shellcode packet, so threads cloned before the exploit are not labeled.
- **The malicious browser extension.** The report calls the password-manager extension malicious but
  names no file. Its native program, `/etc/firefox/native-messaging-hosts/pass_mgr`, is the only file
  with this name and is only ever executed, so it is an L0 file (annotator's decision, 2026-10-08). The
  10 processes that execute it are L1. The extension's other files (`pass_mgr.json`, `manifest.json`,
  `background.js`, `content_script.js`) are only read by Firefox and are not labeled.
- **Whole E3 period.** The labels cover the full THEIA_E3 collection, not only the last, stable part
  (the T3 period used by some prior work).

## Report indicators with no node in the data

| indicator | attack | note |
|---|---|---|
| 104.228.117.212 (www.gatech.edu) | 0410, 0412 | no flow to this address; the shellcode server flows are present |
| 145.199.103.57 (www.allstate.com) | 0410 | no flow |
| 5.214.163.155 (libdrakon) | 0410, 0412 | no flow; the dropped files (xdev, memtrace.so) are present |
| 62.83.155.175 (phishing sender) | Phishing_Email_Link_0410 | the e-mail went through the CADETS mail server |
| process `tcexec` | Phishing_Email_Executable_0413 | the run failed (missing library); the file exists, no process does |

## Deliberate omissions

- **The allstate attempts (04-10).** The data has one flow to the allstate shellcode server
  (61.130.69.232) at 18:25:32Z, received by Firefox 282349. The report says these attempts crashed
  Firefox, so that Firefox is not labeled as exploited; the flow itself is attacker infrastructure and
  is L0.
- **`pass_mgr` process 216244 (04-12).** It receives the shellcode at 12:44:41 EDT, but has no child and
  never contacts loaderDrakon, and the report does not say this attempt worked. It is not identified by
  hand; it is L1 anyway, because it executes the L0 file `pass_mgr`.

## Attribution overrides

The root drakon process of 04-10 (`/home/admin/profile`, 284530) stays alive until 04-12 17:26:30Z and
does most of the 04-12 work. By propagation, it and its children belong to Firefox_Backdoor_Drakon_0410
only. The report (§3.11.1) says the 04-12 attack used this connection, left open from the previous
attack, so `attribution_overrides.csv` adds Browser_Extension_Drakon_Dropper_0412 to 284530, its thread
284531, and its 21 children cloned on 04-12 (23 nodes). Three of the children (248963 to 248965,
09:22 EDT) predate the logged start of the attack (12:44) and have no report line of their own.

## Scope

All four attacks of the report on this host are labeled. PIDSMaker's THEIA_E3 configuration evaluates
two of them, Firefox_Backdoor_Drakon_0410 and Browser_Extension_Drakon_Dropper_0412; the two phishing
attacks (credential theft only, and a failed executable) are labeled for completeness.

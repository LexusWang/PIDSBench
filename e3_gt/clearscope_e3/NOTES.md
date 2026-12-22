# CLEARSCOPE_E3: notes

Caveats, known gaps, and deliberate omissions. Read these before reporting a missing or wrong label.
Numbers that identify nodes are PIDSMaker `index_id`s; page numbers are those printed in the report.
Report times are US Eastern (EDT); times marked Z are UTC.

## Data caveats

- **No remote addresses.** Every netflow node has remote address 0; only the phone's own endpoint is
  recorded. No attacker address can be matched, so there are no network L0 nodes.
- **No control edges.** The dataset has only data-flow operations (READ, WRITE, OPEN, RECVFROM, SENDTO,
  SENDMSG, RECVMSG, CONNECT): no FORK, EXECUTE, or CREATE_OBJECT. Propagation therefore adds no L1
  nodes; the positive nodes are the L0 nodes only.
- **App processes only.** ClearScope records Android app processes. The root drakon process created by
  `elevate` (sessions A4 and A5) never appears, so nothing it did is recorded.
- **Firefox sessions by report time.** Firefox restarts often on this phone, and in each report minute
  exactly one Firefox instance has events: 17:55Z is 290186 (A1), 18:15Z is 290333 (A2), 18:20Z and
  18:22Z are 282354 (A3). The instance between A1 and A2 (290269, 18:03Z to 18:12Z) has no report event
  and is not labeled.
- **Install packages.** The three install files in `/data/local/tmp` are L0 (annotator's decision,
  2026-10-07). The two `base.apk` files are read only by `system_server`, and the install files only by
  `com.android.defcontainer`; both are Android installer processes and become L2 (neutral).

## Report indicators with no node in the data

| indicator | attack | why it does not appear |
|---|---|---|
| all attacker addresses (153.178.46.202, 111.82.111.27, 166.199.230.185, 188.167.106.122, 140.57.183.17, 193.72.18.131, 208.75.117.3, 208.75.117.2, 53.157.70.118) | all | no netflow node records a remote address |
| `.../csb.tracee.27331.27355` (libdrakon) | Firefox_Backdoor_Drakon_0411 | dropped at 14:45 by the root drakon process, which is not recorded (Firefox A3 had ended at 18:38:15Z) |
| `.../libs`, `.../lib`, `.../shared_lib` | Firefox_Backdoor_Drakon_0412 | every 04-12 action runs in the root drakon process; nothing of it is recorded |
| the phishing-link visit | Phishing_Email_Link_0406 | network-only attack; no address is recorded |

As a result, Phishing_Email_Link_0406 and Firefox_Backdoor_Drakon_0412 have no labeled nodes.

## Deliberate omissions

- **Meterpreter stage files (04-13).** The Metasploit app wrote `files/met.jar` and `files/met.dex` at
  14:57Z to 15:22Z, although the report says the payload never downloaded (it also logs "1112 session
  started"). The report does not name these files as the attacker's, so they are not L0; they are L2
  (written by an L0 process).
- **`csb.tracee.<pid>.<tid>` files.** Such files exist in many app directories (130 in Firefox's, one in
  the Metasploit app's) and look like ClearScope's own tracer files. They are not labeled. The
  attacker's libdrakon name above likely imitates them.

## Attribution overrides

None.

## Scope

All four attacks of the report on this host are listed. PIDSMaker's CLEARSCOPE_E3 configuration tests on
04-11 and 04-12 only, so only Firefox_Backdoor_Drakon_0411 affects detector scores there; the 04-13
labels are for completeness.

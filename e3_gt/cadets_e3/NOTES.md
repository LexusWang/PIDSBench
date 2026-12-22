# CADETS_E3: notes

Caveats, known gaps, and deliberate omissions. Read these before reporting a missing or wrong label.
Numbers that identify nodes are PIDSMaker `index_id`s; page numbers are those printed in the report.

## Data caveats

- **Victim IP.** The report gives the victim as 128.55.12.167, but the data records it as 128.55.12.73.
  Network L0 nodes are identified by the remote attacker addresses only, which do match the data.
- **Process names only.** CADETS records only the process name (for example `nginx`), not the
  command line, so no attack command can be matched. The only process evidence is the exploited
  `nginx` of each attack: the instance that first receives data from the attacker's exploit server
  inside the attack. The processes it starts are reached by propagation.
- **Missing file paths.** Most file nodes (about 98%) have no path, so files can only be identified
  when the path is recorded. All payload paths below that do exist in the data have one node each.
- **Reused infrastructure.** The same attacker addresses recur in attacks 11, 12, and 13. A node is
  assigned to the attack whose day it is active in, not by address alone.

## Report indicators with no node in the data

| attack | indicator | report role |
|---|---|---|
| Nginx_Backdoor_06 | 152.111.159.139 | libdrakon download (to /var/log/devc) |
| Nginx_Backdoor_06 | 154.143.113.18 | first netrecon attempt, failed (the report prose writes .145) |
| Nginx_Backdoor_06 | /var/log/devc | libdrakon, injection into sshd failed |
| Nginx_Backdoor_11 | 198.115.236.119 | libdrakon download, failed (the address appears only on 04-13) |
| Nginx_Backdoor_11 | /tmp/grain | libdrakon, injection failed |
| Nginx_Backdoor_12 | 198.115.236.119 | libdrakon download, failed (as above) |
| Nginx_Backdoor_12 | 98.15.44.232 | micro apt download, failed |
| Nginx_Backdoor_13 | /tmp/eWq10bVcx, /tmp/memhelp.so, /tmp/eraseme, /tmp/done.so | libdrakon and its copies, injection failed |

None of these paths or addresses exists anywhere in the CADETS node tables.

## Deliberate omissions

- **sshd on 04-13 (355640).** The report marks every injection into sshd as failed. On 04-13 the sshd
  with the target PID connects to the libdrakon server 198.115.236.119 right after the injection,
  so it likely ran attacker code. But the injection leaves no cross-process edge, and CADETS keeps no
  PIDs, so the link cannot be established from the data. It is left as L2 (neutral), not positive.

## Attribution overrides

- **XIM implant (355357).** Dropped and started on 04-12, so propagation assigns it to
  Nginx_Backdoor_12 only. Its C2 connection stays open, and the report (§3.14) logs the 04-13 attacker
  reconnecting to it. `attribution_overrides.csv` adds Nginx_Backdoor_13.

## Scope

All four attacks of the report on this host are labeled. PIDSMaker's CADETS_E3 configuration has
ground truth for three of them (06, 12, 13). 04-11 is one of its test days, but its attack
(Nginx_Backdoor_11) has no labels there, so its nodes count as benign in PIDSMaker's evaluation.

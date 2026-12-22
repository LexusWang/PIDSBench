# Layered ground truth for DARPA TC E3

Version 1.0.0. Node-level ground truth for DARPA Transparent Computing Engagement 3 (E3) hosts.
It is the ground truth used in the paper [PIDSBench: Towards Solid Ground for Evaluating Provenance-based Intrusion Detection](https://arxiv.org/abs/2612.12181).

Each attack node is labeled with a layer (L0 to L3), the attacks it belongs to, and the time it became malicious.
Every L0 node carries free-text evidence from the DARPA attack report.

## Layers

| layer | name | role | meaning |
|---|---|---|---|
| L0 | anchor | positive | An entity that the attack report documents as part of the attack (an attacker address, a payload file, an exploited or attacker process) and that can be located uniquely in the data. Hand-annotated, with evidence. |
| L1 | causal | positive | Reached from a positive node by a control edge: a process forked or cloned by a positive process, a file created by a positive process, or a process that executes a positive file. Recursive. Fork and create edges count only after the source's compromise time. |
| L2 | forward periphery | neutral | Attack data flowed into it: a data-flow edge from a positive node into it, after that node's compromise time. For example, a file written by a positive process, or a process that reads a positive file. One hop; not propagated further. |
| L3 | backward periphery | neutral | The attack read from it: a data-flow edge from it into a positive node, after that node's compromise time. For example, a file read by a positive process, or a process that writes to a positive file. One hop; not propagated further. |

A node reachable in several ways takes the lowest layer. Positive nodes (L0, L1) are attack nodes.

L0 is the only hand-annotated layer. L1 to L3 are derived from L0 and the provenance graph by
`scripts/derive_layers.py`.

## Files

```
README.md                    this file
CHANGELOG.md                 changes between versions
LICENSE                      labels: CC BY 4.0; code: MIT
scripts/
  derive_layers.py           L0 list + graph dump -> labels of all layers
<dataset>/                   cadets_e3, theia_e3, clearscope_e3
  l0_nodes.yaml              L0 nodes with evidence (hand-annotated)
  attribution_overrides.csv  attacks added to specific positive nodes (hand-annotated)
  labels_l0_l3.csv           labels of all layers (output of derive_layers.py)
  NOTES.md                   data caveats, report indicators missing from the data, deliberate omissions
```

### `l0_nodes.yaml`

One entry per L0 node. The field definitions are repeated at the top of each file.

| field | meaning |
|---|---|
| `node_uuid` | DARPA CDM uuid. With `node_type`, the node's identity. |
| `index_id` | PIDSMaker node id, as in the graph dump below. |
| `node_type` | `P` (process), `F` (file), or `N` (netflow). |
| `attacks` | Attack ids (listed below). |
| `compromise_time` | Nanoseconds since the epoch (the CDM timestamp, UTC). `0` means malicious from first appearance. |
| `compromise_time_iso` | The same time in ISO 8601 UTC; `null` when `compromise_time` is 0. |
| `content` | Process command (or path), file path, or `src->dst` netflow addresses, as recorded in the database. May be empty. |
| `evidence` | Free text: why this node is an attack node. Usually the attack and report section, the indicator, verbatim report excerpts with page numbers, facts from the data, and notes. Page numbers are those printed in the report. Other numbers in the text that identify nodes are `index_id`s. |

### `attribution_overrides.csv`

`node_uuid, index_id, node_type, attack_added, evidence`. Each row adds one attack to a node that is
already positive. These fix a defect of the dataset: an implant from one attack reused by a later one.
Propagation assigns the implant's descendants to the first attack only; the override adds the later
attack. Overrides change nothing else (layer, compromise time, propagation, L2/L3). CADETS has 1 row,
THEIA 23, CLEARSCOPE none. See each dataset's `NOTES.md`.

### `labels_l0_l3.csv`

`node_uuid, index_id, node_type, layer, attacks, compromise_time, content`. One row per labeled node,
sorted by layer, then `index_id`. `attacks` is `;`-separated. `compromise_time` is empty for L2 and L3.
Nodes that are not listed are unlabeled (benign).

| dataset | L0 | L1 | L2 | L3 |
|---|---|---|---|---|
| CADETS_E3 | 36 | 20 | 148 | 26 |
| THEIA_E3 | 67 | 115 | 26,053 | 280 |
| CLEARSCOPE_E3 | 16 | 0 | 2,020 | 3,447 |

## Data version

- **Raw data.** DARPA Transparent Computing Engagement 3, hosts CADETS, THEIA, and CLEARSCOPE.
- **Attack report.** `TC_Ground_Truth_Report_E3_Update.pdf` (Kudu Dynamics), distributed with the E3
  data. Section numbers and page numbers in this release refer to this report.
- **Graph.** The pre-processed E3 databases of PIDSMaker 4.x (the Postgres version, before PIDSMaker
  moved to Parquet files). `index_id` is the node id of these databases. `node_uuid` is the DARPA id
  and does not depend on the database.
- **Graph dump.** Four tables exported from these databases, provided as release assets (below). They
  are the exact input from which `labels_l0_l3.csv` was derived.

The labels cover the full E3 collection of each host (for THEIA, not only its last period).

### Graph dump (release assets)

One archive per dataset in the [`e3-gt-v1` release](https://github.com/LexusWang/PIDSBench/releases/tag/e3-gt-v1).
Each holds a directory `<dataset>_dump/` with four gzip-compressed CSV files:

| file | columns |
|---|---|
| `subject_node_table.csv.gz` | `node_uuid, hash_id, path, cmd, index_id` (processes) |
| `file_node_table.csv.gz` | `node_uuid, hash_id, path, index_id` |
| `netflow_node_table.csv.gz` | `node_uuid, hash_id, src_addr, src_port, dst_addr, dst_port, index_id` |
| `event_table.csv.gz` | `src_index_id, dst_index_id, operation, timestamp_rec` (edges, in information-flow direction; `timestamp_rec` in ns) |

| archive | size | rows (subject / file / netflow / event) | SHA-256 |
|---|---|---|---|
| `cadets_e3_dump.tar` | 236 MB | 224,146 / 2,303,164 / 155,322 / 36,484,667 | `7f22043e43bbf4f24aaa29499d5e7061a49bbd30c389f05fe7490734649b8378` |
| `theia_e3_dump.tar` | 368 MB | 278,363 / 793,899 / 186,100 / 44,366,117 | `2d603a597a73232e48eb78453fe386159096356b02fec4e5ea382e932ae4e6f6` |
| `clearscope_e3_dump.tar` | 85 MB | 12,469 / 76,938 / 279,694 / 18,316,129 | `72e4623ea424a31a6d7885aee0d1e5b9a8aa225621a222df6396cf0ae577178c` |

The dumps are derived from the DARPA TC E3 data; they are redistributed only to make the labels
reproducible, and they remain subject to the terms of the original data.

## Reproducing the labels

```bash
pip install pyyaml
tar -xf cadets_e3_dump.tar          # -> cadets_e3_dump/
python scripts/derive_layers.py \
    --l0 cadets_e3/l0_nodes.yaml \
    --overrides cadets_e3/attribution_overrides.csv \
    --dump cadets_e3_dump \
    --out labels.csv
cmp labels.csv cadets_e3/labels_l0_l3.csv   # identical
```

`derive_layers.py` matches nodes by `node_uuid` and `node_type`, not by `index_id`. It therefore also
runs on a dump with other ids, provided it has the same four tables and columns; it reports each node
whose `index_id` differs.

## Attacks

All attacks that the report lists for each host. A node can belong to several attacks, so per-attack
counts can add up to more than the totals above. Pages are those printed in the report.

### CADETS_E3

| attack | report section | L0 | L1 | L2 | L3 | summary |
|---|---|---|---|---|---|---|
| Nginx_Backdoor_06 | §3.1, p.3 | 9 | 1 | 12 | 11 | Nginx exploited through a malformed HTTP request; drakon runs in nginx memory. The drakon executable and libdrakon are downloaded; injection into sshd fails; the host crashes. |
| Nginx_Backdoor_11 | §3.8, p.16 | 4 | 1 | 5 | 17 | Nginx exploited again; drakon in memory. libdrakon is to be dropped as /tmp/grain; injection fails; the host crashes. |
| Nginx_Backdoor_12 | §3.13, p.23 | 15 | 16 | 128 | 16 | Nginx exploited again; drakon in memory. The drakon executable is elevated to root; the micro apt implant is dropped, run without root, and used to portscan the network. |
| Nginx_Backdoor_13 | §3.14, p.26 | 9 | 3 | 10 | 17 | Nginx exploited again; drakon in memory. The drakon executable is elevated to root; final attempts to inject into sshd fail. |

### THEIA_E3

| attack | report section | L0 | L1 | L2 | L3 | summary |
|---|---|---|---|---|---|---|
| Phishing_Email_Link_0410 | §4.6, p.37 | 7 | 0 | 2 | 0 | Phishing e-mail with a link to www.nasa.ng; the user enters credentials, which are posted to www.foo1.com. Credential theft only; no code runs on the host. |
| Firefox_Backdoor_Drakon_0410 | §3.3, p.7 | 13 | 102 | 759 | 261 | Firefox exploited through a malicious ad (www.allstate.com attempts crash Firefox; www.gatech.edu works); drakon runs in Firefox memory. Drakon is written as /home/admin/clean and elevated to root; that process stops responding. After a second exploit, drakon is written as /home/admin/profile and elevated, and libdrakon is written as /var/log/xdev. |
| Browser_Extension_Drakon_Dropper_0412 | §3.11, p.20 | 47 | 36 | 25,292 | 187 | A malicious password-manager browser extension writes the drakon implant (gtcache) and runs it. The root drakon process left open from 04-10 is also used. Injections into sshd and other processes fail. micro apt is written as /var/log/mail, elevated, used to portscan the network, and removed. |
| Phishing_Email_Executable_0413 | §4.8, p.39 | 1 | 0 | 1 | 0 | Phishing e-mail with a malicious executable (tcexec). The user downloads it; running it fails because of a missing library. |

### CLEARSCOPE_E3

| attack | report section | L0 | L1 | L2 | L3 | summary |
|---|---|---|---|---|---|---|
| Phishing_Email_Link_0406 | §4.2, p.32 | 0 | 0 | 0 | 0 | Phishing e-mail with a link to www.nasa.ng; credential theft only. Network-only, and no remote address is recorded on this host, so no node can be labeled. |
| Firefox_Backdoor_Drakon_0411 | §3.6, p.13 | 4 | 0 | 1,609 | 2,934 | Firefox exploited by browsing to www.mit.gov.jo, in three sessions (A1, A2, A3). From A3 the drakon implant is dropped as shared_files and elevated to a root drakon process. Injection of libdrakon into installd fails. |
| Firefox_Backdoor_Drakon_0412 | §3.7, p.15 | 0 | 0 | 0 | 0 | Continuation through the root drakon process of 04-11: libdrakon and drakon are dropped again and injections fail. Every action runs in the root drakon process, which this host does not record, so no node can be labeled. |
| Metasploit_APK_0413 | §5.1, p.43 | 12 | 0 | 414 | 513 | The user installs and runs a Metasploit APK several times. The report says the meterpreter session keeps failing. |

## Corrections and versions

Open an issue or a pull request for a missing, wrong, or ambiguous label. Please give the node
(`node_uuid` and `node_type`), the change, and the evidence, as in `evidence`. Read the dataset's
`NOTES.md` first: it lists indicators that have no node in the data and nodes left out on purpose.

The version follows `MAJOR.MINOR.PATCH`. A change of any label (added, removed, or changed layer,
attacks, or compromise time) raises MINOR; a change of evidence or documentation only raises PATCH.
`CHANGELOG.md` lists every changed node with its reason. Removed nodes are listed there, not dropped
silently.

## Citation

```bibtex
@misc{pidsbench2026,
  title         = {{PIDSBench}: Towards Solid Ground for Evaluating Provenance-based Intrusion Detection},
  author        = {Wang, Lingzhi},
  year          = {2026},
  eprint        = {2612.12181},
  archivePrefix = {arXiv},
  primaryClass  = {cs.CR}
}
```

## License

The labels and documentation (`l0_nodes.yaml`, `attribution_overrides.csv`, `labels_l0_l3.csv`,
`NOTES.md`, this README) are released under CC BY 4.0. The scripts are released under the MIT License.
The graph dumps in the release assets are derived from the DARPA TC E3 data and are not covered by
these licenses; they remain subject to the terms of the original data. The attack report is not
included; obtain it with the E3 data.

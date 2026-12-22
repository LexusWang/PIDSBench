# PIDSBench

**Towards Solid Ground for Evaluating Provenance-based Intrusion Detection**

Paper: [arXiv:2612.12181](https://arxiv.org/abs/2612.12181)

PIDSBench is a framework for building benchmarks for provenance-based intrusion detection systems (PIDSs). An LLM computer-use agent operates Windows virtual machines as a simulated user, while existing attack-emulation tools run attack chains against the same machines. Every scenario is recorded, so it can be replayed, modified, and annotated with layered ground truth.

This repository also hosts the layered ground truth we built for the DARPA Engagement 3 datasets, and will host our implementations of the TW-EDP and TTPDP metrics.

> **Status: release in progress.** We publish the artifacts of the paper step by step. Released so far: the data and logs of the 12 runs used in the paper ([data release 1](https://github.com/LexusWang/PIDSBench/releases/tag/data-v1)), and the layered ground truth for DARPA E3 ([`e3_gt/`](e3_gt/)). Watch this repository to be notified of the next releases.

## Data release 1

[Download from the `data-v1` release.](https://github.com/LexusWang/PIDSBench/releases/tag/data-v1) It contains one archive per run for the 12 runs used in the paper (4 benign training days and 8 attack days, about 190 MB compressed and 1.8 GB uncompressed). Each archive holds the raw ETW events, the parsed provenance graph, its conversion to the PIDSMaker (OpTC) input format, the layered ground truth (attack days), and the logs of the benign agent and the attacks. `DATA_README.md` in the release describes the layout, formats, redaction, and known limitations; `metadata.tar.gz` holds the file list and the SHA-256 checksums of all files.

## DARPA E3 ground truth

[`e3_gt/`](e3_gt/) holds the layered ground truth (L0–L3) for DARPA TC Engagement 3 CADETS, THEIA, and CLEARSCOPE used in the paper. Each L0 node carries its evidence from the DARPA attack report; L1 to L3 are derived from L0 by a script. The graph dumps needed to reproduce the labels are in the [`e3-gt-v1` release](https://github.com/LexusWang/PIDSBench/releases/tag/e3-gt-v1). See [`e3_gt/README.md`](e3_gt/README.md) for the layers, formats, data version, and how to report corrections.

## Released and planned artifacts

| Artifact | Contents | Status |
|---|---|---|
| PIDSBench datasets | Raw ETW events, parsed provenance graphs, and the conversion to the PIDSMaker (OpTC) input format, for every scenario below | Released (data-v1) |
| Ground truth, PIDSBench | Layered labels (L0–L3), logical time of attack entities, and ATT&CK techniques for every attack | Released (data-v1) |
| Run configurations | Run settings, timelines, personas, and schedules | Planned |
| Framework | Benign Activity Simulator (computer-use agent, personas, schedules), Orchestrator (timelines, pause and resume), collection and parsing pipeline | Planned |
| Ground truth, DARPA E3 | Layered labels (L0–L3) with report evidence for CADETS, THEIA, and CLEARSCOPE, the derivation script, and the graph dumps | Released (`e3_gt/`, e3-gt-v1) |
| Ground truth, DARPA E3, timing and techniques | Logical time of attack entities and ATT&CK techniques for the same datasets | Planned |
| Metrics | TW-EDP and TTPDP, alongside ADP and AUPRC | Planned |
| Analysis | Category lookup table and benign-diversity statistics used in the paper | Planned |

We also plan to archive the data on Zenodo; the DOI will be added here.

## Scenarios

Benign backgrounds (one persona each, simulated on its own Windows virtual machine):

| Background | Description | In the paper |
|---|---|---|
| Office | Marketing coordinator: documents and web browsing with built-in applications | Evaluated |
| Dev | Software developer: Python and PowerShell scripts, Git, command-line tools, package downloads | Evaluated |
| Admin | IT administrator: accounts, services, software deployment, maintenance scripts | Released, not evaluated |
| Home | Non-technical home user: browsing, media, installing free programs through the GUI | Released, not evaluated |

Attack chains:

| Attack | Description |
|---|---|
| A1.1 | Download and execute an implant, escalate privileges, dump credential hives, exfiltrate them over C2, persist |
| A1.2 | A1.1 with the same steps and techniques, made to resemble the Dev persona |
| A2.1 | Insider data collection: a few high-value files staged and archived |
| A2.2 | Insider data collection: bulk copy of source code and documents |
| A2.3 | A2.2 with the copies started by scheduled tasks and spread over several minutes |

## Known limitations

- **Attack network.** To keep the attacks isolated, the attacker machine (C2 and download servers) is on a host-only network. The victim therefore contacts a private subnet that never appears in its benign activity; a rule that flags connections to a previously unseen private subnet detects every A1 attack.
- **Operating system.** The Office, Dev, and Admin personas run on Windows Server 2022, not on a workstation edition of Windows.
- **Removable drives.** The collector does not record writes to removable drives, so the exfiltration step of the collection attacks leaves no trace.
- **Format conversion.** Converting ETW events to the PIDSMaker (OpTC) format loses information; for example, file reads and image loads both become READ events. We release the raw events so that other conversions are possible, and will release the mapping table with the code.
- **Redaction.** In the raw and parsed ETW events, the domain of the host institution in a few automatic DNS queries is replaced by `example.edu` (see `DATA_README.md`).
- **Attack processes are conspicuous.** Almost no attack process has a process neighborhood that also occurs in the benign training data, including those of the stealthy variant A1.2.

## Reproducing the detector results

We run the detectors with PIDSMaker (commit [TBD]) and its published hyperparameters, with two of its options enabled:

- Velox: `--batching.fix_buggy_graph_reindexer=True`
- Orthrus: `--batching.intra_graph_batching.tgn_last_neighbor.fix_buggy_orthrus_TGN=True`

Both options are off by default; the results in the paper cannot be reproduced without them.

## Ethics

The benign activity is generated by an agent from general knowledge of user behavior; it contains no data from real people. All agents run in isolated virtual machines, use no real credentials, and all attack traffic stays inside an isolated host-only network. The attack chains use publicly documented ATT&CK techniques and existing tools; no new vulnerability or exploit is developed.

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

- Data: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- DARPA E3 ground truth: labels and documentation under CC BY 4.0, scripts under MIT (see [`e3_gt/LICENSE`](e3_gt/LICENSE)). The graph dumps in the e3-gt-v1 release are derived from the DARPA data and remain subject to its terms.
- Other code: [TBD]

## Contact

- Lingzhi (Lexus) Wang, `lzwang [at] sc [dot] edu`
- For questions about the data or ground truth, or to report a wrong or missing label, please [open an issue](https://github.com/LexusWang/PIDSBench/issues).

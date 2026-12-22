#!/usr/bin/env python3
"""Derive L1/L2/L3 node labels for a DARPA TC E3 dataset from its L0 list.

Inputs
  --l0         l0_nodes.yaml              the L0 nodes (hand-annotated; see README)
  --overrides  attribution_overrides.csv  attacks added to specific L0/L1 nodes (dataset defects)
  --dump       directory with the PIDSMaker graph dump:
                 subject_node_table.csv.gz  node_uuid, hash_id, path, cmd, index_id
                 file_node_table.csv.gz     node_uuid, hash_id, path, index_id
                 netflow_node_table.csv.gz  node_uuid, hash_id, src_addr, src_port, dst_addr, dst_port, index_id
                 event_table.csv.gz         src_index_id, dst_index_id, operation, timestamp_rec
               (released as <dataset>_dump.tar; see README)
Output
  --out        labels_l0_l3.csv: node_uuid, index_id, node_type, layer, attacks, compromise_time, content
               one row per labeled node, sorted by layer then index_id; unlisted nodes are unlabeled.

Nodes are matched by (node_uuid, node_type), the DARPA CDM identity, and mapped to the dump's
index_id. The index_id column of the input files is only checked against the dump: a mismatch is
reported but not fatal, so the script also works on a PIDSMaker database built with different ids.

Layers (see README.md):
  L0  given (the L0 list).                                                             positive
  L1  causal propagation: reached from a positive node by a control edge
      (FORK/CLONE P->P, CREATE_OBJECT P->F, EXECUTE F->P), recursive to a fixpoint;
      fork and create edges are time-gated at the source's compromise_time.               positive
  L2  forward periphery: dst of a data-flow edge whose src is positive. 1 hop, terminal.  neutral
  L3  backward periphery: src of a data-flow edge whose dst is positive. 1 hop, terminal. neutral
  A node reachable several ways takes the strongest (lowest) layer. Attacks are inherited along edges.
  Attribution overrides are applied last: they add an attack to an already-positive node and change
  nothing else (not the layer, compromise_time, propagation, or L2/L3).

compromise_time is in nanoseconds (the CDM timestamp, UTC epoch); 0 = malicious from first appearance.
Edges are in information-flow direction, as recorded by PIDSMaker.

Requires Python 3.8+ and PyYAML.
"""
import argparse
import csv
import gzip
import sys
from collections import Counter, defaultdict

try:
    import yaml
except ImportError:
    sys.exit("PyYAML required: pip install pyyaml")

# operation -> rule mapping (DARPA TC E3 as imported by PIDSMaker)
CAUSAL_FORK = {"EVENT_FORK", "EVENT_CLONE"}        # P->P
CAUSAL_EXEC = {"EVENT_EXECUTE"}                    # F->P
CAUSAL_CREATE = {"EVENT_CREATE_OBJECT"}            # P->F
DATAFLOW_READ = {"EVENT_READ", "EVENT_OPEN", "EVENT_LSEEK",
                 "EVENT_RECVFROM", "EVENT_RECVMSG", "EVENT_READ_SOCKET_PARAMS"}  # F/N->P
DATAFLOW_WRITE = {"EVENT_WRITE", "EVENT_MODIFY_FILE_ATTRIBUTES",
                  "EVENT_TRUNCATE", "EVENT_UNLINK", "EVENT_RENAME", "EVENT_LINK"}  # P->F
DATAFLOW_NET = {"EVENT_CONNECT", "EVENT_ACCEPT", "EVENT_SENDTO",
                "EVENT_SENDMSG", "EVENT_BIND", "EVENT_WRITE_SOCKET_PARAMS"}  # P<->N/F
DATAFLOW = DATAFLOW_READ | DATAFLOW_WRITE | DATAFLOW_NET
# excluded (no propagation): CLOSE, EXIT, SIGNAL, CHANGE_PRINCIPAL, MMAP, MODIFY_PROCESS, BOOT


def gz(path):
    return gzip.open(path, "rt", encoding="utf-8", errors="replace")


def log(msg):
    print(msg, file=sys.stderr)


# ─────────────────────────────── nodes ───────────────────────────────
def load_nodes(base):
    """idx2type, per-type content maps, and (node_uuid, node_type) -> index_id."""
    idx2type, subj, filep, net, key2idx = {}, {}, {}, {}, {}
    for table, t in (("subject", "P"), ("file", "F"), ("netflow", "N")):
        with gz(f"{base}/{table}_node_table.csv.gz") as f:
            for r in csv.DictReader(f):
                i = r["index_id"]
                idx2type[i] = t
                key2idx[(r["node_uuid"], t)] = i
                if t == "P":
                    subj[i] = {"cmd": r.get("cmd", ""), "path": r.get("path", "")}
                elif t == "F":
                    filep[i] = r.get("path", "")
                else:
                    net[i] = {"src": r.get("src_addr", ""), "dst": r.get("dst_addr", "")}
    log(f"[nodes] P={len(subj)} F={len(filep)} N={len(net)}")
    return idx2type, subj, filep, net, key2idx


def resolve(row, key2idx, what):
    """Map an input row to the dump's index_id by (node_uuid, node_type)."""
    key = (str(row["node_uuid"]), str(row["node_type"]))
    i = key2idx.get(key)
    if i is None:
        sys.exit(f"[error] {what}: node {key} not found in the dump")
    if row.get("index_id") not in (None, "") and str(row["index_id"]) != i:
        log(f"[warn] {what}: node {key} has index_id {i} in this dump, {row['index_id']} in the input")
    return i


def load_l0(path, key2idx):
    mal = {}
    for r in yaml.safe_load(open(path)) or []:
        i = resolve(r, key2idx, "L0")
        if i in mal:
            sys.exit(f"[error] L0: node {r['node_uuid']} listed twice")
        mal[i] = {"layer": 0, "attacks": set(r["attacks"]), "ct": int(r["compromise_time"])}
    log(f"[L0] {len(mal)} nodes")
    return mal


# ─────────────────────── pass 1: control edges ───────────────────────
def scan_control(base):
    fork, execd, creat = defaultdict(list), defaultdict(list), defaultdict(list)
    n = 0
    with gz(f"{base}/event_table.csv.gz") as f:
        r = csv.reader(f); next(r)
        for row in r:
            n += 1
            if n % 5_000_000 == 0:
                log(f"[pass1] {n:,} events")
            if len(row) < 4:
                continue
            s, d, op, ts = row[0], row[1], row[2], row[3]
            if op in CAUSAL_FORK:
                fork[s].append((d, int(ts)))
            elif op in CAUSAL_EXEC:
                execd[s].append((d, int(ts)))     # EXECUTE F->P
            elif op in CAUSAL_CREATE:
                creat[s].append((d, int(ts)))     # CREATE  P->F
    log(f"[pass1] done: {n:,} events | fork={len(fork)} exec={len(execd)} create={len(creat)}")
    return fork, execd, creat


# ─────────────────────── L1 causal fixpoint (time-gated) ───────────────────────
def propagate_causal(mal, fork, execd, creat):
    def add(i, attacks, ct):
        e = mal.get(i)
        if e is None:
            mal[i] = {"layer": 1, "attacks": set(attacks), "ct": ct}
            return True
        before = (len(e["attacks"]), e["ct"])
        e["attacks"] |= set(attacks)
        e["ct"] = min(e["ct"], ct)
        return (len(e["attacks"]), e["ct"]) != before

    changed, rounds = True, 0
    while changed:
        changed = False
        rounds += 1
        for i in list(mal.keys()):
            e = mal[i]
            atks, ct = e["attacks"], e["ct"]
            for child, t in fork.get(i, ()):          # fork children after compromise
                if t >= ct and add(child, atks, t):
                    changed = True
            for fi, t in creat.get(i, ()):            # files created after compromise
                if t >= ct and add(fi, atks, t):
                    changed = True
            for proc, t in execd.get(i, ()):          # processes that execute this positive file
                if add(proc, atks, t):
                    changed = True
    log(f"[L1] fixpoint in {rounds} rounds | positive={len(mal)}")


# ─────────────────────── L2 / L3 data-flow periphery ───────────────────────
def mark_periphery(base, mal):
    """L2: src positive, dst not -> dst, gated at src's ct. L3: dst positive, src not -> src,
    gated at dst's ct. Terminal: periphery never propagates."""
    l2, l3 = defaultdict(set), defaultdict(set)
    n = 0
    with gz(f"{base}/event_table.csv.gz") as f:
        r = csv.reader(f); next(r)
        for row in r:
            n += 1
            if len(row) < 4:
                continue
            s, d, op, ts = row[0], row[1], row[2], row[3]
            if op not in DATAFLOW:
                continue
            es, ed = mal.get(s), mal.get(d)
            if es is not None and ed is None:
                if int(ts) >= es["ct"]:
                    l2[d] |= es["attacks"]
            elif ed is not None and es is None:
                if int(ts) >= ed["ct"]:
                    l3[s] |= ed["attacks"]
    log(f"[periphery] scanned {n:,} events | L2={len(l2)} L3(raw)={len(l3)}")
    return l2, l3


# ─────────────────────── attribution overrides ───────────────────────
def apply_overrides(path, mal, key2idx):
    for r in csv.DictReader(open(path, newline="")):
        i = resolve(r, key2idx, "override")
        if i not in mal:
            sys.exit(f"[error] override {r['node_uuid']} -> {r['attack_added']}: node is not L0/L1 positive")
        mal[i]["attacks"].add(r["attack_added"])
        log(f"[override] {i} += {r['attack_added']}")


# ─────────────────────────────── write out ───────────────────────────────
def write_output(out, mal, l2, l3, idx2type, subj, filep, net, key2idx):
    idx2uuid = {i: u for (u, _), i in key2idx.items()}

    def content(i):
        t = idx2type.get(i, "?")
        if t == "P":
            s = subj.get(i, {})
            return s.get("cmd") or s.get("path") or ""
        if t == "F":
            return filep.get(i, "")
        if t == "N":
            nd = net.get(i, {})
            return f"{nd.get('src', '')}->{nd.get('dst', '')}"
        return ""

    rows = 0
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["node_uuid", "index_id", "node_type", "layer", "attacks", "compromise_time", "content"])
        for i, e in sorted(mal.items(), key=lambda x: (x[1]["layer"], int(x[0]))):   # L0 / L1
            w.writerow([idx2uuid.get(i, ""), i, idx2type.get(i, "?"), e["layer"],
                        ";".join(sorted(e["attacks"])), e["ct"], content(i)])
            rows += 1
        for i, atks in sorted(l2.items(), key=lambda x: int(x[0])):                  # L2
            w.writerow([idx2uuid.get(i, ""), i, idx2type.get(i, "?"), 2, ";".join(sorted(atks)), "", content(i)])
            rows += 1
        for i, atks in sorted(l3.items(), key=lambda x: int(x[0])):                  # L3
            if i in l2:                               # strongest layer wins
                continue
            w.writerow([idx2uuid.get(i, ""), i, idx2type.get(i, "?"), 3, ";".join(sorted(atks)), "", content(i)])
            rows += 1
    by = Counter(e["layer"] for e in mal.values())
    log(f"[out] {rows} labeled nodes -> {out}")
    log(f"  L0={by.get(0, 0)} L1={by.get(1, 0)} L2={len(l2)} L3={sum(1 for i in l3 if i not in l2)}")


def main():
    ap = argparse.ArgumentParser(description="Derive L1-L3 labels for a DARPA TC E3 dataset from its L0 list")
    ap.add_argument("--l0", required=True)
    ap.add_argument("--overrides", required=True)
    ap.add_argument("--dump", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    idx2type, subj, filep, net, key2idx = load_nodes(args.dump)
    mal = load_l0(args.l0, key2idx)
    fork, execd, creat = scan_control(args.dump)
    propagate_causal(mal, fork, execd, creat)
    l2, l3 = mark_periphery(args.dump, mal)
    apply_overrides(args.overrides, mal, key2idx)
    write_output(args.out, mal, l2, l3, idx2type, subj, filep, net, key2idx)


if __name__ == "__main__":
    main()

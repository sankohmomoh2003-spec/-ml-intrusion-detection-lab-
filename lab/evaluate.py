"""
Score the IDS against ground truth: did it detect, classify correctly, localise (attacker IP + victim:port), how fast?

    python lab/evaluate.py [--grace 45]
"""
import argparse, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(HERE, "results")


def load(p):
    return [json.loads(l) for l in open(p) if l.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--grace", type=float, default=45, help="seconds after scenario end in which alerts still count")
    a = ap.parse_args()
    gt, alerts = load(os.path.join(R, "ground_truth.jsonl")), load(os.path.join(R, "alerts.jsonl"))
    alerts = [x for x in alerts if "ts" in x]
    used, rows = set(), []
    for g in gt:
        win = [(i, x) for i, x in enumerate(alerts) if g["start"] - 2 <= x["ts"] <= g["end"] + a.grace]
        mine = [(i, x) for i, x in win if x.get("src_ip") in g["attacker_ips"]]
        used |= {i for i, _ in win}
        fams = {}
        for _, x in mine:
            fams[x["attack"]] = fams.get(x["attack"], 0) + 1
        correct = [x for _, x in mine if x["attack"] == g["family"]]
        first = min((x["ts"] for x in correct), default=None)
        rows.append({"scenario": g["scenario"], "expected": g["family"], "detected": bool(mine),
                     "class_correct": bool(correct), "src_localised": bool(mine),
                     "victim_localised": any(x.get("dst_ip") == g["victim_ip"] for x in correct),
                     "seconds_to_detect": round(first - g["start"], 1) if first else None,
                     "alerts_by_class": fams})
    stray = [x for i, x in enumerate(alerts) if i not in used]
    print(f"{'scenario':<15}{'expected':<11}{'detected':<10}{'class OK':<10}{'src IP':<8}{'victim':<8}{'TTD(s)':<8} alerts")
    for r in rows:
        print(f"{r['scenario']:<15}{r['expected']:<11}{str(r['detected']):<10}{str(r['class_correct']):<10}"
              f"{str(r['src_localised']):<8}{str(r['victim_localised']):<8}{str(r['seconds_to_detect']):<8} {r['alerts_by_class']}")
    print(f"\nAlerts outside any attack window (false positives incl. benign client): {len(stray)}")
    for x in stray[:10]:
        print("  ", x)
    json.dump({"scenarios": rows, "false_alerts": len(stray)}, open(os.path.join(R, "evaluation.json"), "w"), indent=2)


if __name__ == "__main__":
    main()

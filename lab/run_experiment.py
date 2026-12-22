"""
Host-side orchestrator. Runs scenarios in the attacker containers, logs ground truth.

    python lab/run_experiment.py --scenarios all --duration 60 --gap 20
    python lab/run_experiment.py --scenarios "PortScan,DDoS" --duration 45

Writes lab/results/ground_truth.jsonl (one line per scenario with UTC epoch start/end, attacker IPs, expected family).
Benign background traffic from the 'client' container runs for the whole experiment.
"""
import argparse, json, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "preprocessing"))
IPS = {"attacker1": "172.30.0.21", "attacker2": "172.30.0.22", "attacker3": "172.30.0.23", "client": "172.30.0.30"}
FAMILY = {"PortScan": "PortScan", "SSH-Patator": "BruteForce", "FTP-Patator": "BruteForce",
          "DoS slowloris": "DoS", "DoS Hulk": "DoS", "DDoS": "DDoS", "Web Attack": "WebAttack",
          "Bot": "Bot", "Infiltration": "Infiltration", "Heartbleed": "Heartbleed"}
ALL = list(FAMILY)


def dc(*a, **kw):
    return subprocess.Popen(["docker", "compose", "-f", os.path.join(HERE, "docker-compose.yml"), *a], **kw)


def exec_in(svc, scenario, duration):
    return dc("exec", "-T", svc, "python3", "/opt/scenarios.py", scenario, "--target", "victim",
              "--duration", str(duration), stdout=subprocess.DEVNULL)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenarios", default="all")
    ap.add_argument("--duration", type=int, default=60)
    ap.add_argument("--gap", type=int, default=20, help="quiet seconds between attacks (benign only)")
    ap.add_argument("--out", default=os.path.join(HERE, "results", "ground_truth.jsonl"))
    a = ap.parse_args()
    names = ALL if a.scenarios == "all" else [s.strip() for s in a.scenarios.split(",")]
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    total = len(names) * (a.duration + a.gap) + 10
    bg = exec_in("client", "BENIGN", total)                    # benign background for the whole run
    time.sleep(10)
    with open(a.out, "w") as gt:
        for n in names:
            time.sleep(a.gap)
            attackers = ["attacker1", "attacker2", "attacker3"] if n == "DDoS" else ["attacker1"]
            t0 = time.time()
            procs = [exec_in(s, n, a.duration) for s in attackers]
            print(f"[{time.strftime('%H:%M:%S')}] {n} from {attackers}", flush=True)
            [p.wait() for p in procs]
            t1 = time.time()
            gt.write(json.dumps({"scenario": n, "family": FAMILY[n], "start": t0, "end": t1,
                                 "attacker_ips": [IPS[s] for s in attackers], "victim_ip": "172.30.0.10"}) + "\n")
            gt.flush()
    time.sleep(a.gap)           # let the last flows time out
    bg.terminate()
    print("done ->", a.out)


if __name__ == "__main__":
    main()

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
import time
from datetime import datetime, UTC
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import numpy as np  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402

from app import config  # noqa: E402
from engine import model as model_mod  # noqa: E402
from engine.features import FEATURE_VERSION, NUMERIC_FEATURES, FeatureResult  # noqa: E402
from engine.pipeline import analyze, decide  # noqa: E402
from engine.rules import RULES, RULESET_VERSION, evaluate as eval_rules  # noqa: E402
from scripts.evaluate import DEFAULT_CONFIG, charts, defang  # noqa: E402

BASE = "dataset"


def load_rows(rep):
    rows = []
    for path in [rep / "features.csv"] + sorted(rep.glob("features_*.csv")):
        name = BASE if path.name == "features.csv" else path.stem[len("features_"):]
        for r in csv.DictReader(path.open(encoding="utf-8")):
            fr = FeatureResult(values={n: float(r[n]) for n in NUMERIC_FEATURES})
            rules = eval_rules(fr)
            rows.append({"file": r["file"], "set": name, "split": r["split"], "y": int(r["y"]), "fr": fr,
                         "rule_score": rules["score"], "fired": [f["id"] for f in rules["fired"]]})
    return rows


def page_urls(pages, sets):
    urls = {}
    for name in sets:
        labels = pages / name / "labels.csv"
        if labels.exists():
            for r in csv.DictReader(labels.open(encoding="utf-8")):
                urls[(name, r["filename"])] = r.get("source_url") or ""
    return urls


def metrics(y, pred, score=None):
    m = model_mod.metrics(y, pred)
    if score is not None and len(set(y)) == 2:
        m["roc_auc"] = round(float(roc_auc_score(y, score)), 4)
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", default=str(ROOT / "reports"))
    ap.add_argument("--pages", default=str(ROOT / "data" / "datasets"), help="folder holding the saved pages of each set")
    args = ap.parse_args()
    rep, pages = Path(args.reports), Path(args.pages)

    meta = json.loads(model_mod.meta_path(config.MODEL_PATH).read_text(encoding="utf-8"))
    model = model_mod.load(config.MODEL_PATH)
    cfg, used, seed = meta["recommended_config"], meta["feature_order"], meta["seed"]
    old = json.loads((rep / "evaluation.json").read_text(encoding="utf-8"))

    rows = load_rows(rep)
    train = [r for r in rows if r["split"] == "train"]
    test = [r for r in rows if r["split"] != "train"]

    def xy(part):
        return np.array([[r["fr"].values[n] for n in used] for r in part]), np.array([r["y"] for r in part])

    Xtr, ytr = xy(train)
    Xte, yt = xy(test)
    lr = model_mod.make_pipeline("logistic_regression", seed).fit(Xtr, ytr)
    rf = model_mod.make_pipeline("random_forest", seed).fit(Xtr, ytr)
    p_lr = lr.predict_proba(Xte)[:, 1]
    p_rf = rf.predict_proba(Xte)[:, 1]
    p_served = model.pipeline.predict_proba(Xte)[:, 1]
    rule_scores = np.array([r["rule_score"] for r in test])
    w = cfg["ml_weight"]
    hybrid = w * p_served + (1 - w) * rule_scores
    d = DEFAULT_CONFIG
    hybrid_default = d["ml_weight"] * p_lr + (1 - d["ml_weight"]) * rule_scores

    def flag(scores, thr):
        return (scores >= thr).astype(int)

    ts, tp = cfg["suspicious_threshold"], cfg["phishing_threshold"]
    results = {
        "rules_only@0.40": metrics(yt, flag(rule_scores, 0.4), rule_scores),
        "logistic_regression@0.5": metrics(yt, flag(p_lr, 0.5), p_lr),
        "random_forest@0.5": metrics(yt, flag(p_rf, 0.5), p_rf),
        "hybrid_untuned@0.40 (LR, w=0.6)": metrics(yt, flag(hybrid_default, 0.4), hybrid_default),
        "served@suspicious": metrics(yt, flag(hybrid, ts), hybrid),
        "served@phishing": metrics(yt, flag(hybrid, tp), hybrid),
    }
    pred = flag(hybrid, ts)

    sets = list(dict.fromkeys(r["set"] for r in rows))
    by_set = {}
    for name in sets:
        k = np.array([i for i, r in enumerate(test) if r["set"] == name], dtype=int)
        if len(k):
            by_set[name] = {"pages": len(k), "phishing": int(yt[k].sum()), "benign": int(len(k) - yt[k].sum()),
                            "served@suspicious": metrics(yt[k], flag(hybrid[k], ts)),
                            "served@phishing": metrics(yt[k], flag(hybrid[k], tp))}

    n_ph = sum(r["y"] for r in rows)
    n_bn = len(rows) - n_ph
    coverage = []
    for rule in RULES:
        on_ph = sum(1 for r in rows if r["y"] == 1 and rule.id in r["fired"])
        on_bn = sum(1 for r in rows if r["y"] == 0 and rule.id in r["fired"])
        coverage.append({"id": rule.id, "name": rule.name, "weight": rule.weight,
                         "fires_on_phishing_pct": round(100 * on_ph / max(n_ph, 1), 1),
                         "fires_on_benign_pct": round(100 * on_bn / max(n_bn, 1), 1),
                         "precision": round(on_ph / (on_ph + on_bn), 3) if on_ph + on_bn else None})

    urls = page_urls(pages, sets)
    errors = []
    for k, r in enumerate(test):
        if pred[k] != yt[k]:
            ml = model.predict(r["fr"], top_k=3)
            errors.append({
                "type": "false_positive" if pred[k] == 1 else "false_negative",
                "set": r["set"], "file": r["file"], "url": defang(urls.get((r["set"], r["file"]), "")[:120]),
                "hybrid_score": round(float(hybrid[k]), 3), "ml_prob": round(float(p_served[k]), 3),
                "rule_score": round(float(rule_scores[k]), 3), "rules_fired": " ".join(r["fired"]),
                "top_model_features": "; ".join(f"{t['feature']}={t['value']:g} ({t['contribution']:+.3f})"
                                                for t in ml["top_features"]),
                "decision": decide(float(hybrid[k]), cfg),
            })
    with (rep / "errors.csv").open("w", newline="", encoding="utf-8") as f:
        wri = csv.DictWriter(f, fieldnames=list(errors[0].keys()) if errors else ["type"])
        wri.writeheader()
        wri.writerows(errors)
    fp_rules = {}
    for e in errors:
        if e["type"] == "false_positive":
            for rid in e["rules_fired"].split():
                fp_rules[rid] = fp_rules.get(rid, 0) + 1

    lat = []
    for r in test:
        path = pages / r["set"] / r["file"]
        if len(lat) >= 300 or not path.exists():
            continue
        html = path.read_text(encoding="utf-8", errors="replace")
        t0 = time.perf_counter()
        analyze(html, urls.get((r["set"], r["file"])) or None, cfg, model)
        lat.append((time.perf_counter() - t0) * 1000)
    latency = {"pages_timed": len(lat), "mean_ms": round(statistics.mean(lat), 2),
               "median_ms": round(statistics.median(lat), 2),
               "p95_ms": round(float(np.percentile(lat, 95)), 2), "max_ms": round(max(lat), 2)} if lat else old["latency_full_pipeline"]

    fixtures = []
    fx = ROOT / "fixtures" / "tests"
    for row in csv.DictReader((fx / "labels.csv").open(encoding="utf-8")):
        r = analyze((fx / row["filename"]).read_text(encoding="utf-8"), row["source_url"] or None, cfg, model)
        fixtures.append({"file": row["filename"], "expected": row["label"], "actual": r["decision"], "score": r["score"],
                         "ml": r["ml"]["probability"], "rules": [f["id"] for f in r["rules"]["fired"]],
                         "pass": (r["decision"] == "benign") == (row["label"] == "benign")})

    top_lr = sorted(zip(used, lr.named_steps["clf"].coef_[0], strict=False), key=lambda t: abs(t[1]), reverse=True)[:12]
    top_rf = sorted(zip(used, model.pipeline.named_steps["clf"].feature_importances_, strict=False),
                    key=lambda t: t[1], reverse=True)[:12] if meta["algorithm_id"] == "random_forest" else []

    report = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "dataset": {"path": "reports/features*.csv", "name": old["dataset"]["name"], "sets": sets, "pages": len(rows),
                    "phishing": n_ph, "benign": n_bn, "skipped": 0, "train": len(train), "test": len(test),
                    "test_size": old["dataset"]["test_size"], "seed": seed},
        "versions": {"features": FEATURE_VERSION, "rules": RULESET_VERSION},
        "config_default": DEFAULT_CONFIG,
        "config": cfg,
        "cross_validation": meta["cross_validation"],
        "served_algorithm": meta["algorithm_id"],
        "feature_order": used,
        "dropped_size_features": old.get("dropped_size_features", False),
        "fixtures": fixtures,
        "results": results,
        "results_by_set": by_set,
        "latency_full_pipeline": latency,
        "feature_extraction_ms": old["feature_extraction_ms"],
        "rule_coverage": coverage,
        "errors": {"false_positives": sum(e["type"] == "false_positive" for e in errors),
                   "false_negatives": sum(e["type"] == "false_negative" for e in errors),
                   "rules_in_false_positives": dict(sorted(fp_rules.items(), key=lambda t: -t[1]))},
        "top_features_lr": [{"feature": n, "coef": round(float(c), 3)} for n, c in top_lr],
        "top_features_rf": [{"feature": n, "importance": round(float(v), 4)} for n, v in top_rf],
        "saved_model": meta["version"],
    }

    with (rep / "test_predictions.csv").open("w", newline="", encoding="utf-8") as f:
        wri = csv.writer(f)
        wri.writerow(["file", "set", "y", "p_lr", "p_rf", "p_served", "rule_score", "hybrid"])
        for k, r in enumerate(test):
            wri.writerow([r["file"], r["set"], int(yt[k]), round(float(p_lr[k]), 5), round(float(p_rf[k]), 5),
                          round(float(p_served[k]), 5), round(float(rule_scores[k]), 5), round(float(hybrid[k]), 5)])
    (rep / "evaluation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    charts(rep, yt, p_lr, p_rf, rule_scores, hybrid, pred, coverage, top_lr)

    print(f"model {meta['version']}: {len(train)} training pages, {len(test)} test pages")
    print(json.dumps({k: {m: v.get(m) for m in ("precision", "recall", "f1", "false_positive_rate", "roc_auc")}
                      for k, v in results.items()}, indent=2))
    print("confusion matrix:", results["served@suspicious"]["confusion_matrix"])
    print("by set:", json.dumps({k: {"recall": v["served@suspicious"]["recall"], "fpr": v["served@suspicious"]["false_positive_rate"]}
                                 for k, v in by_set.items()}))
    print("fixtures:", [(f["file"], f["expected"], f["actual"]) for f in fixtures if not f["pass"]] or "all pass")
    print("latency:", latency)


if __name__ == "__main__":
    main()

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, UTC
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import f1_score, roc_auc_score  # noqa: E402
from sklearn.model_selection import StratifiedKFold, train_test_split  # noqa: E402

from app import config  # noqa: E402
from engine import model as model_mod  # noqa: E402
from engine.features import FEATURE_VERSION, NUMERIC_FEATURES, FeatureResult, extract  # noqa: E402
from engine.rules import evaluate as eval_rules  # noqa: E402

HEAD = ["file", "split", "y", "rule_score"] + NUMERIC_FEATURES


def page_features(folder, cache, split_of):
    if cache.exists():
        return current_rules(list(csv.DictReader(cache.open(encoding="utf-8"))))
    rows = []
    labels = list(csv.DictReader((folder / "labels.csv").open(encoding="utf-8")))
    for i, row in enumerate(labels, 1):
        html = (folder / row["filename"]).read_text(encoding="utf-8", errors="replace")
        fr = extract(html, row["source_url"] or None)
        values = [row["filename"], "", int(row["label"] == "phishing"), round(eval_rules(fr)["score"], 5)]
        rows.append(dict(zip(HEAD, values + [round(v, 6) for v in fr.vector()], strict=True)))
        if i % 250 == 0:
            print(f"  features: {i}/{len(labels)} ({folder.name})", flush=True)
    for row, split in zip(rows, split_of(len(rows)), strict=True):
        row["split"] = split
    with cache.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=HEAD)
        w.writeheader()
        w.writerows(rows)
    return current_rules(list(csv.DictReader(cache.open(encoding="utf-8"))))


def current_rules(rows):
    for row in rows:
        row["rule_score"] = round(eval_rules(FeatureResult(values={n: float(row[n]) for n in NUMERIC_FEATURES}))["score"], 5)
    return rows


def matrix(rows, used):
    return np.array([[float(r[n]) for n in used] for r in rows]), np.array([int(r["y"]) for r in rows])


def rule_scores(rows):
    return np.array([float(r["rule_score"]) for r in rows])


def calibrate(X, y, rules, seed, max_fpr, weights):
    cv, oof = {}, {}
    for algo in ("logistic_regression", "random_forest"):
        probs = np.zeros(len(y))
        for a, b in StratifiedKFold(n_splits=5, shuffle=True, random_state=seed).split(X, y):
            probs[b] = model_mod.make_pipeline(algo, seed).fit(X[a], y[a]).predict_proba(X[b])[:, 1]
        oof[algo] = probs
        cv[algo] = {"oof_f1@0.5": round(float(f1_score(y, probs >= 0.5)), 4), "oof_roc_auc": round(float(roc_auc_score(y, probs)), 4)}
    algo = max(cv, key=lambda k: (cv[k]["oof_f1@0.5"], cv[k]["oof_roc_auc"]))
    best = None
    for w in weights:
        hybrid = w * oof[algo] + (1 - w) * rules
        for ts in np.arange(0.20, 0.81, 0.02):
            f1 = f1_score(y, hybrid >= ts)
            if best is None or f1 > best[0] + 1e-9 or (abs(f1 - best[0]) <= 1e-9 and abs(ts - 0.5) < abs(best[2] - 0.5)):
                best = (f1, w, round(float(ts), 2), hybrid)
    _, w, ts, hybrid = best
    neg = hybrid[y == 0]
    tp = next((round(float(t), 2) for t in np.arange(ts, 0.99, 0.01) if (neg >= t).mean() <= max_fpr), 0.95)
    return algo, cv, {"phishing_threshold": max(tp, round(ts + 0.05, 2)), "suspicious_threshold": ts, "ml_weight": w, "disabled_rules": []}


def summarize(pipe, order, cfg, sets):
    out = {}
    for name, rows in sets.items():
        X, y = matrix(rows, order)
        s = cfg["ml_weight"] * pipe.predict_proba(X)[:, 1] + (1 - cfg["ml_weight"]) * rule_scores(rows)
        out[name] = {"pages": len(rows), "phishing_pages": int(y.sum()), "legitimate_pages": int(len(y) - y.sum()),
                     "flagged@suspicious": model_mod.metrics(y, (s >= cfg["suspicious_threshold"]).astype(int)),
                     "flagged@phishing": model_mod.metrics(y, (s >= cfg["phishing_threshold"]).astype(int))}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", default=str(ROOT / "reports"))
    ap.add_argument("--add", action="append", default=[], help="folder of extra labelled pages; part goes to training, part is held out")
    ap.add_argument("--holdout", action="append", default=[], help="folder of labelled pages the model never sees")
    ap.add_argument("--previous", default=None, help="model.joblib of an earlier model, for a before/after table")
    ap.add_argument("--test-size", type=float, default=0.3)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--max-fpr", type=float, default=0.02)
    ap.add_argument("--ml-weight", type=float, default=None, help="fix the model's share of the score instead of calibrating it")
    ap.add_argument("--no-save", action="store_true")
    args = ap.parse_args()
    rep = Path(args.reports)
    ev = json.loads((rep / "evaluation.json").read_text(encoding="utf-8"))
    used = ev.get("feature_order", NUMERIC_FEATURES)

    base = list(csv.DictReader((rep / "features.csv").open(encoding="utf-8")))
    if list(base[0].keys()) != HEAD:
        sys.exit("features.csv was produced by a different feature version; re-run scripts/evaluate.py")
    current_rules(base)

    def split_part(n):
        _, te = train_test_split(np.arange(n), test_size=args.test_size, random_state=args.seed)
        test = {int(i) for i in te}
        return ["test" if i in test else "train" for i in range(n)]

    train = [r for r in base if r["split"] == "train"]
    sets = {"dataset test pages": [r for r in base if r["split"] == "test"]}
    added = {}
    for folder in map(Path, args.add):
        rows = page_features(folder, rep / f"features_{folder.name}.csv", split_part)
        train += [r for r in rows if r["split"] == "train"]
        sets[f"{folder.name}, held out of training"] = [r for r in rows if r["split"] == "test"]
        added[folder.name] = sum(r["split"] == "train" for r in rows)
    for folder in map(Path, args.holdout):
        sets[f"{folder.name}, never seen"] = page_features(folder, rep / f"features_{folder.name}.csv", lambda n: ["holdout"] * n)

    X, y = matrix(train, used)
    weights = (args.ml_weight,) if args.ml_weight is not None else (0.5, 0.6, 0.7, 0.8, 0.9, 1.0)
    algo, cv, cfg = calibrate(X, y, rule_scores(train), args.seed, args.max_fpr, weights)
    print("cross-validation:", cv, "-> serving", algo)
    print("recommended config:", cfg)
    pipe = model_mod.make_pipeline(algo, args.seed).fit(X, y)
    if hasattr(pipe.named_steps["clf"], "n_jobs"):
        pipe.named_steps["clf"].n_jobs = 1
    report = {"generated_at": datetime.now(UTC).isoformat(timespec="seconds"), "feature_version": FEATURE_VERSION,
              "train": {"pages": len(train), "phishing": int(y.sum()), "legitimate": int(len(y) - y.sum()), "added": added},
              "cross_validation": cv, "served_algorithm": algo, "config": cfg, "after": summarize(pipe, used, cfg, sets)}

    if args.previous:
        old_path = Path(args.previous)
        old_meta = json.loads(model_mod.meta_path(old_path).read_text(encoding="utf-8"))
        report["before"] = summarize(joblib.load(old_path), old_meta["feature_order"], old_meta["recommended_config"], sets)
        report["previous_model"] = old_meta["version"]

    if not args.no_save:
        mp = config.MODEL_PATH
        joblib.dump(pipe, mp)
        version = ("rf-" if algo == "random_forest" else "lr-") + datetime.now(UTC).strftime("%Y%m%d%H%M%S")
        extra = ", ".join(f"{n} {name}" for name, n in added.items())
        meta = {"version": version, "algorithm": model_mod.ALGORITHM_LABELS[algo], "algorithm_id": algo,
                "recommended_config": cfg, "cross_validation": cv, "feature_version": FEATURE_VERSION, "feature_order": used,
                "trained_at": report["generated_at"], "n_train": len(train), "n_test": sum(len(v) for v in sets.values()),
                "seed": args.seed, "dataset": f"{ev['dataset']['name']} ({len(base)} pages) + {extra}",
                "test_metrics": report["after"]["dataset test pages"]["flagged@suspicious"],
                "rebuilt_from": "reports/features.csv + reports/features_<added set>.csv", "sha256": model_mod._sha256(mp)}
        model_mod.meta_path(mp).write_text(json.dumps(meta, indent=2), encoding="utf-8")
        report["saved_model"] = version
        print(f"saved model {version} -> {mp}")

    (rep / "retrain_extended.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    md = ["# Retrain with live pages", "",
          f"Trained on {report['train']['pages']} pages ({report['train']['phishing']} phishing, {report['train']['legitimate']} legitimate). "
          f"Added to training: {added}. Config: {cfg}.", "",
          "Recall = phishing pages flagged; FPR = legitimate pages flagged. First figure counts suspicious or worse, second counts phishing only.", "",
          "| Pages | Model | Recall | FPR |", "|---|---|---|---|"]
    for when in ("before", "after"):
        for name, m in report.get(when, {}).items():
            s, p = m["flagged@suspicious"], m["flagged@phishing"]
            recall = f"{s['recall']:.3f} / {p['recall']:.3f}" if m["phishing_pages"] else "–"
            fpr = f"{s['false_positive_rate']:.3f} / {p['false_positive_rate']:.3f}" if m["legitimate_pages"] else "–"
            label = report.get("previous_model", "previous") if when == "before" else report.get("saved_model", "new (not saved)")
            md.append(f"| {name} ({m['pages']}) | {label} | {recall} | {fpr} |")
    (rep / "retrain_extended.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()

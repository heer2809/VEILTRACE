"""Reproducible ML training, baseline comparison, ablation study, and artifact registration."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score
from sklearn.model_selection import StratifiedGroupKFold, train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

from app.core.config import MODELS_DIR, PROCESSED_DATA_DIR
from app.core.logging import logger
from app.database.engine import SessionLocal, init_db
from app.database.models import DatasetVersion, ModelVersion
from app.email_analysis.parser import EMAIL_STRUCTURED_FEATURE_NAMES
from app.ml.evaluate import compute_full_evaluation
from app.ml.features import (
    EmailStructuredSelector,
    EmailTextSelector,
    UrlLexicalTransformer,
)
from app.ml.predictor import clear_model_cache


def _build_url_pipeline(clf, mode: str = "combined") -> Pipeline:
    if mode == "lexical_only":
        features = Pipeline([
            ("lexical", UrlLexicalTransformer()),
            ("scaler", StandardScaler()),
        ])
    elif mode == "ngram_only":
        features = TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(3, 5),
            min_df=3,
            max_features=1200,
            sublinear_tf=True,
        )
    else:
        features = FeatureUnion([
            (
                "lexical",
                Pipeline([
                    ("extract", UrlLexicalTransformer()),
                    ("scaler", StandardScaler()),
                ]),
            ),
            (
                "char_ngram",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=3,
                    max_features=1200,
                    sublinear_tf=True,
                ),
            ),
        ])
    return Pipeline([("features", features), ("clf", clf)])


def _build_email_pipeline(clf, mode: str = "combined") -> Pipeline:
    if mode == "structured_only":
        features = Pipeline([
            ("structured", EmailStructuredSelector()),
            ("scaler", StandardScaler()),
        ])
    elif mode == "text_only":
        features = Pipeline([
            ("selector", EmailTextSelector("combined_text")),
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    min_df=3,
                    max_features=2500,
                    stop_words="english",
                    sublinear_tf=True,
                ),
            ),
        ])
    else:
        features = FeatureUnion([
            (
                "text",
                Pipeline([
                    ("selector", EmailTextSelector("combined_text")),
                    (
                        "tfidf",
                        TfidfVectorizer(
                            ngram_range=(1, 2),
                            min_df=3,
                            max_features=2500,
                            stop_words="english",
                            sublinear_tf=True,
                        ),
                    ),
                ]),
            ),
            (
                "structured",
                Pipeline([
                    ("extract", EmailStructuredSelector()),
                    ("scaler", StandardScaler()),
                ]),
            ),
        ])
    return Pipeline([("features", features), ("clf", clf)])


def _extract_feature_names(pipeline: Pipeline) -> List[str]:
    feat_step = pipeline.named_steps["features"]
    try:
        names = feat_step.get_feature_names_out()
        return [str(n) for n in names]
    except Exception:
        return []


def _extract_global_importance(pipeline: Pipeline, top_k: int = 20) -> List[Dict[str, Any]]:
    clf = pipeline.named_steps["clf"]
    names = _extract_feature_names(pipeline)
    if hasattr(clf, "feature_importances_"):
        weights = np.asarray(clf.feature_importances_, dtype=float)
    elif hasattr(clf, "coef_"):
        weights = np.abs(np.asarray(clf.coef_[0], dtype=float))
    else:
        return []

    if len(names) != len(weights):
        names = [f"feature_{i}" for i in range(len(weights))]

    indices = np.argsort(weights)[::-1][:top_k]
    return [
        {"feature": names[i], "importance": round(float(weights[i]), 5)}
        for i in indices
        if weights[i] > 0
    ]


def _make_candidates(seed: int = 42, include_ensembles: bool = True) -> List[Tuple[str, Any]]:
    candidates = [
        (
            "LogisticRegression",
            LogisticRegression(max_iter=1000, class_weight="balanced", C=1.5, random_state=seed),
        )
    ]
    if include_ensembles:
        candidates.extend(
            [
                (
                    "RandomForestClassifier",
                    RandomForestClassifier(
                        n_estimators=180,
                        max_depth=18,
                        min_samples_leaf=2,
                        class_weight="balanced",
                        random_state=seed,
                        n_jobs=-1,
                    ),
                ),
                (
                    "GradientBoostingClassifier",
                    GradientBoostingClassifier(
                        n_estimators=140,
                        learning_rate=0.08,
                        max_depth=4,
                        random_state=seed,
                    ),
                ),
            ]
        )
    return candidates


def _group_split_url_dataset(df: pd.DataFrame, seed: int = 42):
    """Split URLs into 70/15/15 train/val/test strictly grouped by registered_domain."""
    X = df["url"].tolist()
    y = df["label"].to_numpy(dtype=int)
    groups = df["registered_domain"].astype(str).tolist()

    sgkf_test = StratifiedGroupKFold(n_splits=6, shuffle=True, random_state=seed)
    train_val_idx, test_idx = next(sgkf_test.split(X, y, groups))

    X_tv = [X[i] for i in train_val_idx]
    y_tv = y[train_val_idx]
    g_tv = [groups[i] for i in train_val_idx]

    sgkf_val = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    tr_rel, val_rel = next(sgkf_val.split(X_tv, y_tv, g_tv))

    train_idx = train_val_idx[tr_rel]
    val_idx = train_val_idx[val_rel]
    return train_idx, val_idx, test_idx


def train_url_models(seed: int = 42) -> Dict[str, Any]:
    url_csv = PROCESSED_DATA_DIR / "url_dataset.csv"
    url_meta_path = PROCESSED_DATA_DIR / "url_dataset_meta.json"
    if not url_csv.exists():
        raise FileNotFoundError("url_dataset.csv not found. Run dataset_builder first.")

    df = pd.read_csv(url_csv)
    dataset_meta = json.loads(url_meta_path.read_text(encoding="utf-8"))

    train_idx, val_idx, test_idx = _group_split_url_dataset(df, seed=seed)
    X_all = df["url"].astype(str).tolist()
    y_all = df["label"].to_numpy(dtype=int)

    X_train = [X_all[i] for i in train_idx]
    y_train = y_all[train_idx]
    X_val = [X_all[i] for i in val_idx]
    y_val = y_all[val_idx]
    X_test = [X_all[i] for i in test_idx]
    y_test = y_all[test_idx]

    # Compare baselines on validation set, and record held-out test metrics cleanly
    baseline_results = []
    fitted_candidates = {}
    best_name = ""
    best_val_score = -1.0

    large_corpus = len(df) >= 50000
    for alg_name, clf in _make_candidates(seed=seed, include_ensembles=not large_corpus):
        pipe = _build_url_pipeline(clf, mode="combined")
        pipe.fit(X_train, y_train)
        val_prob = pipe.predict_proba(X_val)[:, 1]
        val_pred = (val_prob >= 0.5).astype(int)
        val_f1 = float(f1_score(y_val, val_pred, zero_division=0))
        val_prauc = float(average_precision_score(y_val, val_prob))
        selection_metric = 0.5 * val_f1 + 0.5 * val_prauc

        fitted_candidates[alg_name] = pipe
        if selection_metric > best_val_score:
            best_val_score = selection_metric
            best_name = alg_name

    for alg_name, pipe in fitted_candidates.items():
        test_prob = pipe.predict_proba(X_test)[:, 1]
        ev = compute_full_evaluation(y_test, test_prob)
        baseline_results.append(
            {
                "algorithm": alg_name,
                "precision": ev["precision"],
                "recall": ev["recall"],
                "f1": ev["f1"],
                "accuracy": ev["accuracy"],
                "roc_auc": ev["roc_auc"],
                "pr_auc": ev["pr_auc"],
                "selected": alg_name == best_name,
            }
        )

    best_pipe = fitted_candidates[best_name]
    test_prob = best_pipe.predict_proba(X_test)[:, 1]
    global_imp = _extract_global_importance(best_pipe, top_k=20)
    full_metrics = compute_full_evaluation(
        y_test,
        test_prob,
        global_importance=global_imp,
    )
    full_metrics["baseline_comparison"] = baseline_results

    # Ablation experiment using LogisticRegression across feature subsets on identical split
    ablation_results = []
    ablation_modes = (
        [("lexical_only", "URL Lexical Features Only (23 features)")]
        if large_corpus
        else [
            ("lexical_only", "URL Lexical Features Only (23 features)"),
            ("ngram_only", "URL Char N-gram TF-IDF Only"),
        ]
    )
    for mode, label in ablation_modes:
        ab_pipe = _build_url_pipeline(
            LogisticRegression(max_iter=1000, class_weight="balanced", C=1.5, random_state=seed),
            mode=mode,
        )
        ab_pipe.fit(X_train, y_train)
        ab_prob = ab_pipe.predict_proba(X_test)[:, 1]
        ab_ev = compute_full_evaluation(y_test, ab_prob)
        ablation_results.append(
            {
                "experiment": label,
                "precision": ab_ev["precision"],
                "recall": ab_ev["recall"],
                "f1": ab_ev["f1"],
                "roc_auc": ab_ev["roc_auc"],
            }
        )
    ablation_results.append(
        {
            "experiment": "Combined (Lexical + Char N-grams)",
            "precision": full_metrics["precision"],
            "recall": full_metrics["recall"],
            "f1": full_metrics["f1"],
            "roc_auc": full_metrics["roc_auc"],
        }
    )
    full_metrics["ablation_results"] = ablation_results

    # Compute background feature mean vector on training set for SHAP / linear attribution
    X_train_transformed = best_pipe.named_steps["features"].transform(X_train)
    bg_sample = X_train_transformed[: min(60, X_train_transformed.shape[0])].toarray()
    bg_mean = np.asarray(X_train_transformed.mean(axis=0)).ravel()

    version_tag = "url-v2.0.0"
    artifact_path = MODELS_DIR / "url_classifier_latest.joblib"
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "task_type": "url",
            "version_tag": version_tag,
            "algorithm": best_name,
            "pipeline": best_pipe,
            "feature_names": _extract_feature_names(best_pipe),
            "background_sample": bg_sample,
            "background_mean": bg_mean,
            "trained_at": datetime.now(timezone.utc).isoformat(),
        },
        artifact_path,
        compress=3,
    )

    return {
        "task_type": "url",
        "name": f"VEILTRACE URL Phishing Classifier ({best_name})",
        "algorithm": best_name,
        "version_tag": version_tag,
        "artifact_path": str(artifact_path),
        "dataset_meta": dataset_meta,
        "params": {
            "seed": seed,
            "split_strategy": "StratifiedGroupKFold (grouped by registered_domain)",
            "candidate_strategy": (
                "LogisticRegression only for corpora >= 50000 rows"
                if large_corpus
                else "LogisticRegression, RandomForest, and GradientBoosting"
            ),
            "train_count": int(len(X_train)),
            "val_count": int(len(X_val)),
            "test_count": int(len(X_test)),
            "model_params": str(best_pipe.named_steps["clf"].get_params()),
        },
        "metrics": full_metrics,
    }


def train_email_models(seed: int = 42) -> Dict[str, Any]:
    email_csv = PROCESSED_DATA_DIR / "email_dataset.csv"
    email_meta_path = PROCESSED_DATA_DIR / "email_dataset_meta.json"
    if not email_csv.exists():
        raise FileNotFoundError("email_dataset.csv not found. Run dataset_builder first.")

    df = pd.read_csv(email_csv)
    df["combined_text"] = df["combined_text"].fillna("")
    for col in EMAIL_STRUCTURED_FEATURE_NAMES:
        df[col] = df[col].fillna(0.0).astype(float)

    dataset_meta = json.loads(email_meta_path.read_text(encoding="utf-8"))
    y = df["label"].to_numpy(dtype=int)

    df_tv, df_test, y_tv, y_test = train_test_split(
        df, y, test_size=0.15, stratify=y, random_state=seed
    )
    df_train, df_val, y_train, y_val = train_test_split(
        df_tv, y_tv, test_size=0.1765, stratify=y_tv, random_state=seed
    )

    baseline_results = []
    fitted_candidates = {}
    best_name = ""
    best_mode = ""
    best_val_score = -1.0

    for mode in ("combined", "text_only", "structured_only"):
        for alg_name, clf in _make_candidates(seed=seed):
            candidate_name = f"{alg_name} ({mode})"
            pipe = _build_email_pipeline(clf, mode=mode)
            pipe.fit(df_train, y_train)
            val_prob = pipe.predict_proba(df_val)[:, 1]
            val_pred = (val_prob >= 0.5).astype(int)
            val_f1 = float(f1_score(y_val, val_pred, zero_division=0))
            val_prauc = float(average_precision_score(y_val, val_prob))
            selection_metric = 0.5 * val_f1 + 0.5 * val_prauc

            fitted_candidates[candidate_name] = pipe
            if selection_metric > best_val_score:
                best_val_score = selection_metric
                best_name = candidate_name
                best_mode = mode

    for candidate_name, pipe in fitted_candidates.items():
        test_prob = pipe.predict_proba(df_test)[:, 1]
        ev = compute_full_evaluation(y_test, test_prob)
        baseline_results.append(
            {
                "algorithm": candidate_name,
                "precision": ev["precision"],
                "recall": ev["recall"],
                "f1": ev["f1"],
                "accuracy": ev["accuracy"],
                "roc_auc": ev["roc_auc"],
                "pr_auc": ev["pr_auc"],
                "selected": candidate_name == best_name,
            }
        )

    best_pipe = fitted_candidates[best_name]
    test_prob = best_pipe.predict_proba(df_test)[:, 1]
    global_imp = _extract_global_importance(best_pipe, top_k=20)
    full_metrics = compute_full_evaluation(
        y_test,
        test_prob,
        global_importance=global_imp,
    )
    full_metrics["baseline_comparison"] = baseline_results

    # Ablation study on identical email train/test split
    ablation_results = []
    for mode, label in [
        ("structured_only", "Email Forensic Metadata Features Only (14 features)"),
        ("text_only", "Email Subject+Body TF-IDF Only"),
        ("combined", "Combined (Text TF-IDF + Forensic Metadata)"),
    ]:
        ab_pipe = _build_email_pipeline(
            LogisticRegression(max_iter=1000, class_weight="balanced", C=1.5, random_state=seed),
            mode=mode,
        )
        ab_pipe.fit(df_train, y_train)
        ab_prob = ab_pipe.predict_proba(df_test)[:, 1]
        ab_ev = compute_full_evaluation(y_test, ab_prob)
        ablation_results.append(
            {
                "experiment": label,
                "precision": ab_ev["precision"],
                "recall": ab_ev["recall"],
                "f1": ab_ev["f1"],
                "roc_auc": ab_ev["roc_auc"],
            }
        )
    full_metrics["ablation_results"] = ablation_results

    X_train_transformed = best_pipe.named_steps["features"].transform(df_train)
    bg_sample = X_train_transformed[: min(60, X_train_transformed.shape[0])].toarray()
    bg_mean = np.asarray(X_train_transformed.mean(axis=0)).ravel()

    version_tag = "email-v2.0.0"
    artifact_path = MODELS_DIR / "email_classifier_latest.joblib"
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "task_type": "email",
            "version_tag": version_tag,
            "algorithm": best_name,
            "feature_mode": best_mode,
            "pipeline": best_pipe,
            "feature_names": _extract_feature_names(best_pipe),
            "background_sample": bg_sample,
            "background_mean": bg_mean,
            "trained_at": datetime.now(timezone.utc).isoformat(),
        },
        artifact_path,
        compress=3,
    )

    return {
        "task_type": "email",
        "name": f"VEILTRACE Email Phishing Classifier ({best_name})",
        "algorithm": best_name,
        "version_tag": version_tag,
        "artifact_path": str(artifact_path),
        "dataset_meta": dataset_meta,
        "params": {
            "seed": seed,
            "split_strategy": "Stratified 70/15/15 train/val/test after SHA-256 deduplication",
            "selection_strategy": "Validation F1 and PR-AUC across classifiers and feature modes",
            "feature_mode": best_mode,
            "train_count": int(len(df_train)),
            "val_count": int(len(df_val)),
            "test_count": int(len(df_test)),
            "model_params": str(best_pipe.named_steps["clf"].get_params()),
        },
        "metrics": full_metrics,
    }


def register_trained_models_in_db(results: List[Dict[str, Any]]) -> None:
    """Persist dataset provenance and active model versions in SQLite."""
    init_db()
    db = SessionLocal()
    try:
        for res in results:
            dmeta = res["dataset_meta"]
            dv = DatasetVersion(
                name=dmeta["name"],
                task_type=dmeta["task_type"],
                source=dmeta["source"],
                license_info=dmeta["license_info"],
                record_count=dmeta["record_count"],
                class_distribution_json=json.dumps(dmeta["class_distribution"]),
                sha256_hash=dmeta["sha256_hash"],
                notes=dmeta["notes"],
            )
            db.add(dv)
            db.flush()

            # Deactivate previous active versions for this task
            existing = db.query(ModelVersion).filter(ModelVersion.task_type == res["task_type"]).all()
            for old in existing:
                old.is_active = False

            mv = db.query(ModelVersion).filter(ModelVersion.version_tag == res["version_tag"]).first()
            if mv:
                mv.name = res["name"]
                mv.algorithm = res["algorithm"]
                mv.dataset_version_id = dv.id
                mv.params_json = json.dumps(res["params"])
                mv.metrics_json = json.dumps(res["metrics"])
                mv.artifact_path = res["artifact_path"]
                mv.is_active = True
                mv.trained_at = datetime.now(timezone.utc)
            else:
                db.add(
                    ModelVersion(
                        name=res["name"],
                        task_type=res["task_type"],
                        algorithm=res["algorithm"],
                        version_tag=res["version_tag"],
                        dataset_version_id=dv.id,
                        params_json=json.dumps(res["params"]),
                        metrics_json=json.dumps(res["metrics"]),
                        artifact_path=res["artifact_path"],
                        is_active=True,
                    )
                )
        db.commit()
    finally:
        db.close()
    clear_model_cache()


def run_training_pipeline(seed: int = 42) -> Dict[str, Any]:
    url_res = train_url_models(seed=seed)
    email_res = train_email_models(seed=seed)
    register_trained_models_in_db([url_res, email_res])

    report_path = MODELS_DIR / "evaluation_report.json"
    report_path.write_text(json.dumps({"url": url_res, "email": email_res}, indent=2), encoding="utf-8")
    logger.info("Training pipeline complete. Evaluation report saved to %s", report_path)
    return {"url": url_res, "email": email_res}


if __name__ == "__main__":
    out = run_training_pipeline(seed=42)
    for k, v in out.items():
        print(f"=== {k.upper()} ({v['algorithm']}) ===")
        print(json.dumps({
            "precision": v["metrics"]["precision"],
            "recall": v["metrics"]["recall"],
            "f1": v["metrics"]["f1"],
            "accuracy": v["metrics"]["accuracy"],
            "roc_auc": v["metrics"]["roc_auc"],
            "pr_auc": v["metrics"]["pr_auc"],
            "confusion_matrix": v["metrics"]["confusion_matrix"],
            "baseline_comparison": v["metrics"]["baseline_comparison"],
            "ablation_results": v["metrics"]["ablation_results"],
        }, indent=2))

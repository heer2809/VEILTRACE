"""Held-out ML evaluation utilities: metrics, curves, thresholds, and error analysis."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)


def compute_full_evaluation(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    sample_texts: Optional[List[str]] = None,
    global_importance: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Compute held-out test metrics, confusion matrix, ROC/PR curves, threshold sweep, and FP/FN error samples."""
    y_pred = (y_prob >= 0.5).astype(int)

    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    accuracy = float(accuracy_score(y_true, y_pred))
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist()

    roc_auc = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) > 1 else None
    pr_auc = float(average_precision_score(y_true, y_prob)) if len(np.unique(y_true)) > 1 else None

    # Downsampled ROC curve points for frontend rendering
    roc_points: List[Dict[str, float]] = []
    pr_points: List[Dict[str, float]] = []
    if len(np.unique(y_true)) > 1:
        fpr, tpr, _ = roc_curve(y_true, y_prob)
        step = max(1, len(fpr) // 40)
        for i in range(0, len(fpr), step):
            roc_points.append({"fpr": round(float(fpr[i]), 4), "tpr": round(float(tpr[i]), 4)})
        if roc_points[-1]["fpr"] != 1.0 or roc_points[-1]["tpr"] != 1.0:
            roc_points.append({"fpr": 1.0, "tpr": 1.0})

        p_arr, r_arr, _ = precision_recall_curve(y_true, y_prob)
        step_pr = max(1, len(p_arr) // 40)
        for i in range(0, len(p_arr), step_pr):
            pr_points.append({"recall": round(float(r_arr[i]), 4), "precision": round(float(p_arr[i]), 4)})

    # Threshold sweep
    thresholds = [0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90]
    threshold_analysis = []
    neg_total = max(1, int((y_true == 0).sum()))
    for th in thresholds:
        pred_t = (y_prob >= th).astype(int)
        fp = int(((pred_t == 1) & (y_true == 0)).sum())
        threshold_analysis.append(
            {
                "threshold": th,
                "precision": round(float(precision_score(y_true, pred_t, zero_division=0)), 4),
                "recall": round(float(recall_score(y_true, pred_t, zero_division=0)), 4),
                "f1": round(float(f1_score(y_true, pred_t, zero_division=0)), 4),
                "false_positive_rate": round(fp / neg_total, 4),
            }
        )

    # False positive and false negative error samples (masked/truncated for safe reporting)
    fp_samples = []
    fn_samples = []
    if sample_texts is not None:
        for idx in range(len(y_true)):
            if y_true[idx] == 0 and y_pred[idx] == 1 and len(fp_samples) < 8:
                fp_samples.append({
                    "sample": str(sample_texts[idx])[:140],
                    "predicted_prob": round(float(y_prob[idx]), 4),
                    "true_label": "legitimate",
                })
            elif y_true[idx] == 1 and y_pred[idx] == 0 and len(fn_samples) < 8:
                fn_samples.append({
                    "sample": str(sample_texts[idx])[:140],
                    "predicted_prob": round(float(y_prob[idx]), 4),
                    "true_label": "phishing",
                })

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "pr_auc": round(pr_auc, 4) if pr_auc is not None else None,
        "confusion_matrix": cm,
        "threshold_analysis": threshold_analysis,
        "roc_curve": roc_points,
        "pr_curve": pr_points,
        "global_feature_importance": global_importance or [],
        "error_analysis": {
            "false_positives_sample": fp_samples,
            "false_negatives_sample": fn_samples,
        },
    }

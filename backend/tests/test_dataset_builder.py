from __future__ import annotations

import json

import pandas as pd
import pytest

from app.ml import dataset_builder


def test_user_url_import_normalizes_source_labels_and_domains(tmp_path, monkeypatch):
    source = tmp_path / "urls.csv"
    pd.DataFrame(
        [
            {"URL": "http://suspect.com/login", "label": 0},
            {"URL": "https://trusted.com/", "label": 1},
        ]
    ).to_csv(source, index=False)
    processed = tmp_path / "processed"
    monkeypatch.setattr(dataset_builder, "PROCESSED_DATA_DIR", processed)

    meta = dataset_builder._build_user_url_dataset(source)

    result = pd.read_csv(processed / "url_dataset.csv")
    assert result["label"].tolist() == [1, 0]
    assert result["registered_domain"].tolist() == ["suspect.com", "trusted.com"]
    assert meta["class_distribution"] == {"phishing": 1, "legitimate": 1}
    assert json.loads((processed / "url_dataset_meta.json").read_text())["source"] == "urls.csv"


def test_user_email_import_extracts_features_and_deduplicates(tmp_path, monkeypatch):
    source = tmp_path / "emails.csv"
    rows = [
        {
            "sender": "staff@enron.com",
            "receiver": "team@example.com",
            "date": "Mon, 01 Jan 2001 00:00:00 +0000",
            "subject": "Project update",
            "body": "The project schedule is attached for review.",
            "label": 0,
            "urls": "",
        },
        {
            "sender": "alert@suspicious.com",
            "receiver": "user@example.com",
            "date": "Tue, 02 Jan 2001 00:00:00 +0000",
            "subject": "Verify your account immediately",
            "body": "Click to verify your password http://suspect.com/login",
            "label": 1,
            "urls": "http://suspect.com/login",
        },
        {
            "sender": "other@enron.com",
            "receiver": "team@example.com",
            "date": "Wed, 03 Jan 2001 00:00:00 +0000",
            "subject": "Project update",
            "body": "The project schedule is attached for review.",
            "label": 0,
            "urls": "",
        },
    ]
    pd.DataFrame(rows).to_csv(source, index=False)
    processed = tmp_path / "processed"
    monkeypatch.setattr(dataset_builder, "PROCESSED_DATA_DIR", processed)

    meta = dataset_builder._build_user_email_dataset(source)

    result = pd.read_csv(processed / "email_dataset.csv")
    assert result["label"].tolist() == [0, 1]
    assert result.loc[1, "url_count"] == 1
    assert meta["record_count"] == 2
    assert meta["class_distribution"] == {"phishing": 1, "legitimate": 1}


def test_user_dataset_import_rejects_non_binary_labels(tmp_path, monkeypatch):
    source = tmp_path / "urls.csv"
    pd.DataFrame([{"URL": "https://example.com", "label": 2}]).to_csv(source, index=False)
    monkeypatch.setattr(dataset_builder, "PROCESSED_DATA_DIR", tmp_path / "processed")

    with pytest.raises(ValueError, match="binary labels"):
        dataset_builder._build_user_url_dataset(source)


def test_user_url_import_records_parser_limit_exclusions(tmp_path, monkeypatch):
    source = tmp_path / "urls.csv"
    pd.DataFrame(
        [
            {"URL": "https://valid.com/", "label": 0},
            {"URL": "https://valid.org/" + "a" * 4100, "label": 1},
            {"URL": "https://another.net/", "label": 1},
        ]
    ).to_csv(source, index=False)
    processed = tmp_path / "processed"
    monkeypatch.setattr(dataset_builder, "PROCESSED_DATA_DIR", processed)

    meta = dataset_builder._build_user_url_dataset(source)

    assert meta["input_record_count"] == 3
    assert meta["record_count"] == 2
    assert meta["rejected_record_count"] == 1

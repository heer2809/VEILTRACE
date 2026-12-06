"""Reproducible dataset acquisition, deduplication, and provenance recording for VEILTRACE."""

from __future__ import annotations

import bz2
import csv
import hashlib
import io
import json
import mailbox
import random
import re
import tarfile
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import httpx
import pandas as pd

from app.core.config import BASE_DIR, PROCESSED_DATA_DIR, RAW_DATA_DIR
from app.core.logging import logger
from app.email_analysis.parser import EMAIL_STRUCTURED_FEATURE_NAMES, parse_email_bytes_or_text
from app.url_analysis.parser import parse_url_safely

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
PHISHING_DB_ACTIVE_URL = "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt"
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
SPAMASSASSIN_HAM_URL = "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham.tar.bz2"
NAZARIO_2023_URL = "https://monkey.org/~jose/phishing/phishing-2023"
NAZARIO_2024_URL = "https://monkey.org/~jose/phishing/phishing-2024"

_HTTP_URL_RE = re.compile(r"https?://[^\s<>'\"\)\]]+", re.IGNORECASE)
_BENIGN_PATHS = [
    "/",
    "/about",
    "/docs/getting-started",
    "/support/help",
    "/news/2026/overview",
    "/products/catalog",
    "/search?q=security",
    "/account/preferences",
    "/blog/engineering-update",
    "/contact",
]

_USER_URL_DATASET = BASE_DIR.parent / "PhiUSIIL_Phishing_URL_Dataset.csv"
_USER_EMAIL_DATASET = BASE_DIR.parent / "Nazario_5.csv"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_binary_labels(df: pd.DataFrame) -> pd.Series:
    labels = pd.to_numeric(df["label"], errors="raise")
    if labels.isna().any() or set(labels.unique()) != {0, 1}:
        raise ValueError("Dataset must contain both non-empty binary labels 0 and 1.")
    return labels.astype("int8")


def _build_user_url_dataset(source_path: Path) -> dict:
    """Convert the user-provided PhiUSIIL URL CSV to VEILTRACE's raw-URL schema."""
    df = pd.read_csv(source_path, usecols=["URL", "label"], dtype={"URL": "string"})
    labels = _read_binary_labels(df)
    if df["URL"].isna().any() or df["URL"].str.strip().eq("").any():
        raise ValueError(f"{source_path.name} contains empty URL values.")

    records = []
    rejected_overlong = 0
    for row_number, (url, source_label) in enumerate(zip(df["URL"], labels), start=2):
        try:
            parsed = parse_url_safely(str(url))
        except ValueError as exc:
            if "exceeds maximum allowed length" in str(exc):
                rejected_overlong += 1
                continue
            raise ValueError(f"Invalid URL at row {row_number} of {source_path.name}: {exc}") from exc
        records.append(
            {
                "url": parsed.normalized_url,
                "registered_domain": parsed.registered_domain,
                # PhiUSIIL uses 1 for legitimate and 0 for phishing.
                "label": 1 - int(source_label),
                "source": source_path.name,
            }
        )
    if not records or len({record["label"] for record in records}) != 2:
        raise ValueError(f"{source_path.name} must contain usable URLs from both classes.")

    PROCESSED_DATA_DIR.mkdir(parents=True, exist_ok=True)
    csv_path = PROCESSED_DATA_DIR / "url_dataset.csv"
    url_df = pd.DataFrame(records)
    url_df.to_csv(csv_path, index=False)
    meta = {
        "name": "VEILTRACE User-Provided URL Corpus",
        "task_type": "url",
        "source": source_path.name,
        "license_info": "Not declared in the source file; verify dataset terms before redistribution.",
        "input_record_count": int(len(df)),
        "record_count": int(len(url_df)),
        "rejected_record_count": rejected_overlong,
        "class_distribution": {
            "phishing": int((url_df["label"] == 1).sum()),
            "legitimate": int((url_df["label"] == 0).sum()),
        },
        "sha256_hash": _sha256_file(csv_path),
        "source_sha256_hash": _sha256_file(source_path),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "notes": (
            "Original labels are inverted during import (source 0=phishing, 1=legitimate) "
            "to match VEILTRACE's 0=legitimate, 1=phishing convention. URLs are parsed "
            "offline; evaluation splits are grouped by registered domain. Records exceeding "
            f"the parser's 4096-character limit were excluded: {rejected_overlong}."
        ),
    }
    if rejected_overlong:
        logger.warning(
            "Excluded %s overlong URLs from %s due to the parser's 4096-character limit.",
            rejected_overlong,
            source_path.name,
        )
    (PROCESSED_DATA_DIR / "url_dataset_meta.json").write_text(
        json.dumps(meta, indent=2), encoding="utf-8"
    )
    return meta


def _header_value(value: object) -> str:
    return re.sub(r"[\r\n]+", " ", str(value or "")).strip()


def _build_user_email_dataset(source_path: Path) -> dict:
    """Parse user-provided email rows through the same safe feature extractor as inference."""
    columns = ["sender", "receiver", "date", "subject", "body", "label", "urls"]
    df = pd.read_csv(source_path, usecols=columns, dtype={"label": "string"})
    labels = _read_binary_labels(df)
    records = []
    seen_text: Dict[str, int] = {}
    for row_number, (_, row) in enumerate(df.iterrows(), start=2):
        values = {name: "" if pd.isna(row[name]) else str(row[name]) for name in columns if name != "label"}
        body = values["body"]
        if values["urls"].strip():
            body = f"{body}\nExtracted links: {values['urls']}".strip()
        raw_email = (
            f"From: {_header_value(values['sender'])}\n"
            f"To: {_header_value(values['receiver'])}\n"
            f"Date: {_header_value(values['date'])}\n"
            f"Subject: {_header_value(values['subject'])}\n\n"
            f"{body}"
        )
        try:
            parsed = parse_email_bytes_or_text(raw_email)
        except ValueError as exc:
            raise ValueError(f"Invalid email at row {row_number} of {source_path.name}: {exc}") from exc

        text_norm = re.sub(r"\s+", " ", parsed.combined_ml_text.strip().lower())
        if not text_norm:
            continue
        digest = _sha256_bytes(text_norm.encode("utf-8", errors="ignore"))
        label = int(labels.iloc[row_number - 2])
        previous_label = seen_text.get(digest)
        if previous_label is not None:
            if previous_label != label:
                raise ValueError(
                    f"Conflicting labels for duplicate email text at row {row_number} "
                    f"of {source_path.name}."
                )
            continue
        seen_text[digest] = label

        record = {
            "content_hash": digest,
            "subject": parsed.subject[:200],
            "from_domain": parsed.from_domain,
            "combined_text": parsed.combined_ml_text[:8000],
            "label": label,
            "source": source_path.name,
        }
        record.update(parsed.features)
        records.append(record)

    if not records or len({record["label"] for record in records}) != 2:
        raise ValueError(f"{source_path.name} must contain usable examples from both classes.")

    PROCESSED_DATA_DIR.mkdir(parents=True, exist_ok=True)
    csv_path = PROCESSED_DATA_DIR / "email_dataset.csv"
    email_df = pd.DataFrame(records)
    email_df.to_csv(csv_path, index=False)
    meta = {
        "name": "VEILTRACE User-Provided Email Corpus",
        "task_type": "email",
        "source": source_path.name,
        "license_info": "Not declared in the source file; verify dataset terms before redistribution.",
        "record_count": int(len(email_df)),
        "class_distribution": {
            "phishing": int((email_df["label"] == 1).sum()),
            "legitimate": int((email_df["label"] == 0).sum()),
        },
        "sha256_hash": _sha256_file(csv_path),
        "source_sha256_hash": _sha256_file(source_path),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "notes": (
            "Source labels are retained (0=legitimate, 1=phishing). Duplicate normalized "
            "subject/body text is removed; email features are extracted with VEILTRACE's "
            "offline-safe parser. Evaluation uses stratified holdout splits."
        ),
    }
    (PROCESSED_DATA_DIR / "email_dataset_meta.json").write_text(
        json.dumps(meta, indent=2), encoding="utf-8"
    )
    return meta


def _build_user_provided_datasets() -> Dict[str, dict]:
    return {
        "url": _build_user_url_dataset(_USER_URL_DATASET),
        "email": _build_user_email_dataset(_USER_EMAIL_DATASET),
    }


def _download_if_missing(url: str, dest: Path, timeout: float = 45.0) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size > 0:
        logger.info("Using cached raw dataset file: %s", dest.name)
        return dest
    logger.info("Downloading public dataset from %s -> %s", url, dest.name)
    with httpx.Client(follow_redirects=True, timeout=timeout) as client:
        resp = client.get(url)
        resp.raise_for_status()
        dest.write_bytes(resp.content)
    return dest


def _extract_spamassassin_ham(tar_path: Path, max_emails: int = 1600) -> Tuple[List[bytes], List[str]]:
    """Extract raw RFC-822 messages and legitimate embedded HTTP URLs from SpamAssassin easy_ham."""
    emails_raw: List[bytes] = []
    extracted_urls: List[str] = []

    with bz2.open(tar_path, "rb") as bz_file:
        with tarfile.open(fileobj=bz_file, mode="r:") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                name_lower = member.name.lower()
                if name_lower.endswith("cmds"):
                    continue
                f = tf.extractfile(member)
                if f is None:
                    continue
                raw = f.read()
                if len(raw) < 80:
                    continue
                emails_raw.append(raw)
                # Also harvest legitimate URLs mentioned in ham emails for realistic benign URL coverage
                try:
                    text = raw.decode("utf-8", errors="ignore")
                    for m in _HTTP_URL_RE.findall(text):
                        cleaned = m.rstrip(".,;)>\"'")
                        if 12 <= len(cleaned) <= 220 and "localhost" not in cleaned.lower():
                            extracted_urls.append(cleaned)
                except Exception:
                    pass
                if len(emails_raw) >= max_emails:
                    break

    return emails_raw, extracted_urls


def _extract_nazario_mbox(mbox_path: Path, max_emails: int = 900) -> List[bytes]:
    """Read raw RFC-822 phishing messages from a Nazario CC-BY-4.0 mbox file."""
    emails_raw: List[bytes] = []
    mbox = mailbox.mbox(str(mbox_path))
    try:
        for msg in mbox:
            raw_bytes = msg.as_bytes()
            if len(raw_bytes) >= 80:
                emails_raw.append(raw_bytes)
            if len(emails_raw) >= max_emails:
                break
    finally:
        mbox.close()
    return emails_raw


def build_datasets(seed: int = 42) -> Dict[str, dict]:
    """
    Download public licensed datasets, deduplicate, extract schema-compliant datasets,
    and write provenance metadata cards to backend/data/processed/.
    """
    provided_sources = [_USER_URL_DATASET, _USER_EMAIL_DATASET]
    if any(path.exists() for path in provided_sources):
        missing = [path.name for path in provided_sources if not path.is_file()]
        if missing:
            raise FileNotFoundError(
                "Both user-provided datasets are required when either is present; "
                f"missing: {', '.join(missing)}"
            )
        return _build_user_provided_datasets()

    RAW_DATA_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DATA_DIR.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)

    # 1. Fetch public corpora
    openphish_path = _download_if_missing(OPENPHISH_FEED_URL, RAW_DATA_DIR / "openphish_feed.txt")
    phishdb_path = _download_if_missing(PHISHING_DB_ACTIVE_URL, RAW_DATA_DIR / "phishing_db_active.txt")
    tranco_zip_path = _download_if_missing(TRANCO_ZIP_URL, RAW_DATA_DIR / "tranco_top1m.csv.zip")
    sa_ham_path = _download_if_missing(SPAMASSASSIN_HAM_URL, RAW_DATA_DIR / "20030228_easy_ham.tar.bz2")
    naz23_path = _download_if_missing(NAZARIO_2023_URL, RAW_DATA_DIR / "nazario_phishing_2023.mbox")

    # 2. Parse SpamAssassin ham emails + harvest benign URLs
    ham_raw_list, ham_urls_raw = _extract_spamassassin_ham(sa_ham_path, max_emails=1000)
    naz23_raw = _extract_nazario_mbox(naz23_path, max_emails=600)

    # 3. Build deduplicated URL dataset
    url_records: List[dict] = []
    seen_urls = set()
    domain_counts: Dict[str, int] = {}

    def _add_url(url_str: str, label: int, source_tag: str, max_per_domain: int = 2):
        try:
            parsed = parse_url_safely(url_str)
        except ValueError:
            return
        norm = parsed.normalized_url.lower()
        if norm in seen_urls:
            return
        dom = parsed.registered_domain or parsed.hostname
        if domain_counts.get(dom, 0) >= max_per_domain:
            return
        seen_urls.add(norm)
        domain_counts[dom] = domain_counts.get(dom, 0) + 1
        url_records.append(
            {
                "url": parsed.original_url,
                "registered_domain": dom,
                "label": label,
                "source": source_tag,
            }
        )

    # Phishing URLs: OpenPhish + deterministic sample from MIT-licensed Phishing.Database
    for line in openphish_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.strip().startswith("http"):
            _add_url(line.strip(), 1, "openphish_community")

    phishdb_lines = [
        l.strip()
        for l in phishdb_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if l.strip().startswith("http")
    ]
    rng.shuffle(phishdb_lines)
    for line in phishdb_lines:
        if sum(1 for r in url_records if r["label"] == 1) >= 2200:
            break
        _add_url(line, 1, "phishing_database_mit")

    # Legitimate URLs: SpamAssassin ham URLs + Tranco top domains (with varied benign paths)
    rng.shuffle(ham_urls_raw)
    for u in ham_urls_raw:
        if sum(1 for r in url_records if r["label"] == 0) >= 700:
            break
        _add_url(u, 0, "spamassassin_ham_urls")

    with zipfile.ZipFile(tranco_zip_path, "r") as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as cf:
            text_stream = io.TextIOWrapper(cf, encoding="utf-8", errors="ignore")
            reader = csv.reader(text_stream)
            tranco_domains = []
            for idx, row in enumerate(reader):
                if len(row) >= 2:
                    tranco_domains.append(row[1].strip().lower())
                if idx >= 12000:
                    break
    rng.shuffle(tranco_domains)
    for dom in tranco_domains:
        if sum(1 for r in url_records if r["label"] == 0) >= 2200:
            break
        path_suffix = rng.choice(_BENIGN_PATHS)
        _add_url(f"https://{dom}{path_suffix}", 0, "tranco_top_domains")

    url_df = pd.DataFrame(url_records)
    url_csv_path = PROCESSED_DATA_DIR / "url_dataset.csv"
    url_df.to_csv(url_csv_path, index=False)

    url_meta = {
        "name": "VEILTRACE Curated Public URL Corpus v1",
        "task_type": "url",
        "source": "OpenPhish Community Feed + Phishing.Database (MIT) + Tranco Top-1M + SpamAssassin easy_ham URLs",
        "license_info": "OpenPhish (community research) / Phishing.Database (MIT) / Tranco (research open) / SpamAssassin (Apache)",
        "record_count": int(len(url_df)),
        "class_distribution": {
            "phishing": int((url_df["label"] == 1).sum()),
            "legitimate": int((url_df["label"] == 0).sum()),
        },
        "sha256_hash": _sha256_file(url_csv_path),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "notes": "Deduplicated by normalized URL and capped at <=2 URLs per registered domain; split by domain group to prevent leakage.",
    }
    (PROCESSED_DATA_DIR / "url_dataset_meta.json").write_text(json.dumps(url_meta, indent=2), encoding="utf-8")

    # 4. Build deduplicated Email dataset
    email_records: List[dict] = []
    seen_email_hashes = set()

    def _add_email(raw_bytes: bytes, label: int, source_tag: str):
        try:
            parsed = parse_email_bytes_or_text(raw_bytes)
        except ValueError:
            return
        text_norm = re.sub(r"\s+", " ", parsed.combined_ml_text.strip().lower())
        if len(text_norm) < 25:
            return
        digest = _sha256_bytes(text_norm.encode("utf-8", errors="ignore"))
        if digest in seen_email_hashes:
            return
        seen_email_hashes.add(digest)
        row = {
            "content_hash": digest,
            "subject": parsed.subject[:200],
            "from_domain": parsed.from_domain,
            "combined_text": parsed.combined_ml_text[:8000],
            "label": label,
            "source": source_tag,
        }
        for fname in EMAIL_STRUCTURED_FEATURE_NAMES:
            row[fname] = parsed.features[fname]
        email_records.append(row)

    for raw in ham_raw_list:
        _add_email(raw, 0, "spamassassin_easy_ham_2003")

    for raw in naz23_raw:
        _add_email(raw, 1, "nazario_phishing_2023")

    email_df = pd.DataFrame(email_records)
    email_csv_path = PROCESSED_DATA_DIR / "email_dataset.csv"
    email_df.to_csv(email_csv_path, index=False)

    email_meta = {
        "name": "VEILTRACE Curated Public Email Corpus v1",
        "task_type": "email",
        "source": "Jose Nazario Phishing Corpus (2023) + Apache SpamAssassin easy_ham (2003)",
        "license_info": "Nazario Corpus (CC-BY-4.0) / SpamAssassin Public Corpus (Apache)",
        "record_count": int(len(email_df)),
        "class_distribution": {
            "phishing": int((email_df["label"] == 1).sum()),
            "legitimate": int((email_df["label"] == 0).sum()),
        },
        "sha256_hash": _sha256_file(email_csv_path),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "notes": "Exact-text SHA-256 deduplicated before stratified splitting. Natural ~29%/71% class imbalance addressed via balanced class weights and PR-AUC evaluation; temporal/corpus shift documented in limitations.",
    }
    (PROCESSED_DATA_DIR / "email_dataset_meta.json").write_text(json.dumps(email_meta, indent=2), encoding="utf-8")

    return {"url": url_meta, "email": email_meta}


if __name__ == "__main__":
    summary = build_datasets()
    print(json.dumps(summary, indent=2))

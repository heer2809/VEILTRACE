# Dataset Cards & Provenance

## User-provided training inputs

When both files are in the repository root, dataset preparation uses these CSVs instead of downloading the fallback corpora below:

| File | Task | Input records | Source label convention | VEILTRACE label convention |
|---|---|---:|---|---|
| `PhiUSIIL_Phishing_URL_Dataset.csv` | URL | 235,795 | `0 = phishing`, `1 = legitimate` | `0 = legitimate`, `1 = phishing` (inverted during import) |
| `Nazario_5.csv` | Email | 3,065 before exact subject/body deduplication | `0 = legitimate`, `1 = phishing` | `0 = legitimate`, `1 = phishing` |

**Imported data:** URL `n=235,791` (100,941 phishing / 134,850 legitimate; four URLs over the parser's 4,096-character limit excluded); email `n=3,053` (1,555 phishing / 1,498 legitimate; 12 duplicate subject/body records removed).

| File | Source SHA-256 | Processed CSV SHA-256 |
|---|---|---|
| `PhiUSIIL_Phishing_URL_Dataset.csv` | `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6` | `f69f431309ebd6db7df6ed1af8f17f3e79b414b6550ff58cb9b1e99af026ed60` |
| `Nazario_5.csv` | `afef69828165619ced6661ca14a95444a1db82c7b25ae9c2619bbbb108844a44` | `2a00518df365d10677c8e283a882317b25423cc04c19763f7734bc71941d84ca` |

The email importer builds parser-compatible records from the sender, recipient, date, subject, body, and URL fields. The URL importer parses URLs offline and retains registered domains for leakage-resistant grouped splits. User-provided files do not declare licenses in their schema; verify their terms before redistribution. Evaluation reports omit raw test examples.

The dataset builder uses the local mode only when both named files are present. If just one is present, it fails with an explicit error rather than unexpectedly downloading another dataset.

## 1. `VEILTRACE Curated Public URL Corpus v1` (`url_dataset.csv`)
- **Task**: Binary URL Phishing Classification (`0 = legitimate`, `1 = phishing`)
- **Total Deduplicated Records**: `4,400` (`2,200` phishing / `2,200` legitimate)
- **Processed CSV SHA-256**: `5830d479fef0f20baef238d8808ca3116836b4953428066375723f1f934b555a`
- **Collection Timestamp**: `2026-12-05T20:46:09Z`

### Sources & Licensing
| Subset | Source | License / Terms | Notes |
|---|---|---|---|
| Phishing (`n=2,200`) | OpenPhish Community Feed (`openphish.com/feed.txt`) + Phishing.Database (`mitchellkrogza/Phishing.Database` active links) | OpenPhish community research feed; Phishing.Database MIT License | Active real-world phishing URLs; capped at <=2 per registered domain |
| Legitimate (`n=2,200`) | URLs extracted from SpamAssassin `easy_ham` emails + Tranco Top-1M (`tranco-list.eu`, Le Pochat et al. NDSS 2019) | SpamAssassin Apache Public Corpus; Tranco open research list | Tranco root domains augmented with benign web paths to avoid trivial root-vs-path leakage |

---

## 2. `VEILTRACE Curated Public Email Corpus v1` (`email_dataset.csv`)
- **Task**: Binary Email Phishing Classification (`0 = legitimate`, `1 = phishing`)
- **Total Deduplicated Records**: `1,390` (`394` phishing / `996` legitimate — natural 28.3% / 71.7% imbalance)
- **Processed CSV SHA-256**: `24612c7b62cfd0593f1448bb313e81ded7a42421dc81e5ae70ecb8adbb008393`
- **Collection Timestamp**: `2026-12-05T20:46:18Z`

### Sources & Licensing
| Subset | Source | License / Terms | Notes |
|---|---|---|---|
| Phishing (`n=394`) | Jose Nazario Public Phishing Corpus (`phishing-2023`, `monkey.org/~jose/phishing/`) | **CC-BY-4.0** (attribution required) | Hand-classified real-world phishing mbox archive (419 raw -> 394 unique after SHA-256 body deduplication) |
| Legitimate (`n=996`) | Apache SpamAssassin Public Corpus (`20030228_easy_ham.tar.bz2`) | Apache / Public Corpus | Legitimate personal and technical mailing-list emails (1,000 parsed -> 996 unique) |

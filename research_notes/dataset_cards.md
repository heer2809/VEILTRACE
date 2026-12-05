# Dataset Cards & Provenance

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

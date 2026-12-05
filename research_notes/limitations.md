# Known Limitations & Potential Biases

1. **Email Corpus & Temporal Shift (`easy_ham` 2003 vs. Nazario 2023)**:
   - The held-out email F1 (`0.9739`) and ROC-AUC (`1.0000`) reflect discrimination between 2003 SpamAssassin mailing-list/plain-text ham and 2023 Nazario HTML-heavy phishing emails.
   - Because modern legitimate transactional emails also contain HTML MIME parts and multiple links, performance on contemporary corporate/transactional ham may exhibit higher false-positive rates than measured on `easy_ham`. Collecting a modern licensed benign email corpus (e.g., contemporary synthetic or consented organizational newsletters) is recommended future work.

2. **URL Path-Distribution Bias**:
   - While Tranco Top-1M benign domains were augmented with realistic paths and supplemented with real URLs extracted from SpamAssassin ham emails, active phishing feeds (OpenPhish / Phishing.Database) often include randomized deployment hosts (`vercel.app`, `pages.dev`, `workers.dev`, `netlify.app`) that character n-grams can latch onto.
   - As a result, legitimate sites hosted on shared PaaS platforms may receive elevated ML suspicion scores; analysts must inspect the heuristic breakdown and Domain Intelligence page rather than treating ML probability as proof.

3. **Heuristic & Statistical Non-Determinism**:
   - Features such as `.xyz` TLD, URL length, or authentication keyword presence occur in legitimate systems as well. VEILTRACE explicitly labels heuristic rules separately from ML predictions and never presents a feature correlation as proof of malicious intent.

4. **External Threat Intelligence Dependencies**:
   - VirusTotal, URLhaus, and AbuseIPDB integrations are disabled (`not_configured`) unless server-side API keys are supplied in `.env`.
   - Public RDAP and live DNS/TLS lookups require outbound network access; when offline or rate-limited, VEILTRACE marks fields `unavailable` rather than guessing values.

5. **Static Analysis Boundary**:
   - VEILTRACE intentionally does not detonate attachments in a sandbox or execute JavaScript in a headless browser on untrusted URLs; dynamic client-side cloaking or zero-day binary payloads are outside static/header/lexical scope.

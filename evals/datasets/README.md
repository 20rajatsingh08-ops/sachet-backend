# SACHET Offline Evaluation Datasets

All evaluation datasets are loaded **strictly offline** via `evals/datasets/loader.py`. Outbound HTTP/HTTPS requests are prohibited during dataset ingestion so malicious URLs or payloads are never fetched or opened.

## Standardized Schema (`EvalSample`)
| Field | Allowed Values | Description |
| :--- | :--- | :--- |
| `sample_id` | string | Unique fixture identifier |
| `category` | `url`, `sms`, `email`, `pii`, `media` | Target evaluation modality |
| `content` | string | Sanitized URL, message text, email body, or prompt snippet |
| `label` | `malicious`, `benign`, `ambiguous`, `pii_present`, `no_pii` | Ground-truth label |
| `source_dataset` | string | Origin feed/dataset identifier |
| `metadata` | JSON object | Optional headers, `sender_hint`, `auth_results`, or `pii_categories` |

## Included Templates
- `urls_sample.csv`: Balanced malicious-pattern URLs + benign Tranco-style domains.
- `comms_sample.csv`: Balanced SMS spam/phishing emails + benign ham messages.
- `pii_sample.jsonl`: Prompt snippets with ground-truth `pii_categories`.

## Public Feed Sources (Sanitize & Download Offline)
- **URLhaus** (abuse.ch): CSV/JSON recent malware URLs
- **PhishTank / OpenPhish**: Verified phishing URL feeds
- **Tranco Top 1M**: Benign domain list (`tranco-list.eu`)
- **UCI SMS Spam Collection / Kaggle Phishing Email Dataset**: Labeled communications benchmarks

# PII-safe Logging Utility

A small, self-contained Python module that demonstrates "beacon-grade" safeguards for logging.

This repo contains a compact, well-tested example of secure logging practices meant for teaching and prototyping.

Files
- `pii_logger.py` — main module. Exposes `PiiLogger`, `AuditLevel`, `ConsentRequiredError`, and `LogEntry`.
- `test_pii_logger.py` — unit tests covering detection, redaction, consent enforcement, and audit levels.
- `requirements.txt` — empty for this demo (no third-party dependencies).

Goals and design principles
- Minimize accidental PII leaks by default.
- Require explicit consent for per-user logging.
- Make diagnostic correlation possible without storing raw PII (hashed values in DIAG).
- Keep behavior deterministic and easy to test (in-memory store, pure-Python).

Features (detailed)

- Audit levels
	- NONE: logging is suppressed. Call `set_audit_level(AuditLevel.NONE)` to disable writes.
	- MINIMAL (default): logs are written with PII redacted.
	- DIAG: logs are written with PII redacted, and deterministic SHA-256 hashes of each detected PII value are included in the log metadata for safe correlation.

- Consent-aware logging
	- Per-user consent model: call `require_consent(user_id)` to grant consent for logging messages associated with that user.
	- If `log(user_id, message)` is called with a `user_id` that has not granted consent, a `ConsentRequiredError` is raised.
	- `revoke_consent(user_id)` removes consent.

- PII detection and redaction
	- Email addresses (regex-based)
	- Phone numbers (multiple formats, requires >=7 digits to avoid short-number false positives)
	- GPS-like coordinates (decimal lat,long patterns)
	- Simple two-word name heuristic (conservative: both parts > 2 chars and not common stopwords)
	- Redaction tokens used in messages: `[REDACTED:EMAIL]`, `[REDACTED:PHONE]`, `[REDACTED:GPS]`, `[REDACTED:NAME]`.

- DIAG metadata
	- When audit level is DIAG, the logger adds `metadata["pii_hashes"]` to each `LogEntry` with mapping from PII type to a list of SHA-256 hex digests of the detected values.
	- This allows correlation across logs without storing raw PII.

- Thread-safety and in-memory store
	- `PiiLogger` uses a reentrant lock to protect consent and the in-memory log list.
	- Logs are stored in memory as `LogEntry` dataclass instances; call `get_logs()` to retrieve a shallow copy.

API reference

- Class: `PiiLogger(audit_level: AuditLevel = AuditLevel.MINIMAL)`
	- `require_consent(user_id: str) -> None`
	- `revoke_consent(user_id: str) -> None`
	- `has_consent(user_id: str) -> bool`
	- `set_audit_level(level: AuditLevel) -> None`
	- `get_audit_level() -> AuditLevel`
	- `log(user_id: Optional[str], message: str) -> bool`
		- If `user_id` is provided, consent must be granted or `ConsentRequiredError` is raised.
		- Returns True if a log entry was created (i.e., audit level != NONE), False otherwise.
	- `get_logs() -> List[LogEntry]` — returns a shallow copy of recorded entries.
	- `clear_logs() -> None` — clears the in-memory log store.

- `LogEntry` fields
	- `timestamp` (ISO 8601 UTC string)
	- `user_id` (optional string)
	- `audit_level` (AuditLevel)
	- `message` (redacted string)
	- `pii_count` (int)
	- `metadata` (dict) — contains `pii_hashes` in DIAG mode.

Examples

Minimal logging with consent:

```python
from pii_logger import PiiLogger, AuditLevel

logger = PiiLogger()  # MINIMAL by default
logger.require_consent("user1")
logger.log("user1", "Contact: daniel@example.com")
for e in logger.get_logs():
		print(e.timestamp, e.message, e.pii_count)
```

DIAG mode (safe correlation using hashes):

```python
logger.set_audit_level(AuditLevel.DIAG)
logger.log("user1", "email daniel@company.com and GPS 37.7,-122.4")
entry = logger.get_logs()[-1]
print(entry.metadata["pii_hashes"])
```

How to run the unit tests (Windows cmd.exe)

```bat
C:/path/to/venv/Scripts/python.exe -m pip install -r requirements.txt
C:/path/to/venv/Scripts/python.exe -m unittest test_pii_logger.py -v
```

Design considerations & limitations

- Heuristic detection: This demo uses regexes and a very small name heuristic. That is intentionally conservative and will both miss some PII and occasionally misidentify non-PII text.
- Production recommendations: integrate with proven PII detection/NER libraries (Azure Presidio, spaCy with PII models, etc.), add secure persistent storage, access controls, and retention policies.
- Timezone-aware timestamps: the implementation uses UTC ISO strings; consider using timezone-aware datetime objects in production.

Security & privacy posture

- Default to MINIMAL audit level and explicit consent to minimize accidental collection.
- Redaction is the default; DIAG replaces raw PII with SHA-256 digests to allow safe correlation.

Contact / next steps

If you want, I can:
- Add a Python logging.Handler wrapper to integrate with the standard `logging` module.
- Replace heuristics with an optional, configurable NER/PII backend.
- Add configurable retention and export/ingest hooks to secure storage.


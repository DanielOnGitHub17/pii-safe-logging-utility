"""PII-safe logging utility with consent-aware logging and audit levels.

Design notes:
- Audit levels: NONE / MINIMAL / DIAG (default MINIMAL)
- Consent: per-user consent required before logging user-associated messages
- Redaction: emails, phone numbers, GPS lat/long, simple name heuristics
- DIAG mode stores deterministic SHA256 hashes of detected PII (no raw PII)

This module is intentionally self-contained and uses an in-memory store so
unit tests can exercise behavior deterministically.
"""
from __future__ import annotations

import re
import hashlib
import threading
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import List, Dict, Optional, Any


class AuditLevel(Enum):
    NONE = 0
    MINIMAL = 1
    DIAG = 2


@dataclass
class LogEntry:
    timestamp: str
    user_id: Optional[str]
    audit_level: AuditLevel
    message: str
    pii_count: int
    metadata: Dict[str, Any] = field(default_factory=dict)


class ConsentRequiredError(PermissionError):
    pass


class PiiLogger:
    # Regex patterns
    EMAIL_RE = re.compile(r"[\w\.-]+@[\w\.-]+\.[A-Za-z]{2,}")
    PHONE_RE = re.compile(r"(?:(?:\+?\d{1,3})[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})")
    # GPS-like: two decimal numbers separated by comma/space
    GPS_RE = re.compile(r"[-+]?\d{1,2}\.\d+\s*[,;\s]\s*[-+]?\d{1,3}\.\d+")
    # Simple name heuristic: Two capitalized words (First Last)
    NAME_RE = re.compile(r"\b([A-Z][a-z]{1,}\s+[A-Z][a-z]{1,})\b")
    # Words that often appear capitalized but are not personal names in short contexts
    NAME_STOPWORDS = {
        "The", "This", "That", "A", "An", "Is", "Are", "Was", "Were", "Year", "State", "Of", "In", "On", "At"
    }

    REDACTION_TOKENS = {
        "EMAIL": "[REDACTED:EMAIL]",
        "PHONE": "[REDACTED:PHONE]",
        "GPS": "[REDACTED:GPS]",
        "NAME": "[REDACTED:NAME]"
    }

    def __init__(self, audit_level: AuditLevel = AuditLevel.MINIMAL):
        self._audit_level = audit_level
        self._consent: set[str] = set()
        self._logs: List[LogEntry] = []
        self._lock = threading.RLock()

    # Consent management
    def require_consent(self, user_id: str) -> None:
        """Grant consent for a user id; idempotent."""
        with self._lock:
            self._consent.add(user_id)

    def revoke_consent(self, user_id: str) -> None:
        with self._lock:
            self._consent.discard(user_id)

    def has_consent(self, user_id: str) -> bool:
        with self._lock:
            return user_id in self._consent

    def set_audit_level(self, level: AuditLevel) -> None:
        with self._lock:
            self._audit_level = level

    def get_audit_level(self) -> AuditLevel:
        with self._lock:
            return self._audit_level

    # Detection / redaction
    def _hash(self, value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    def _detect_pii(self, text: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []

        for m in self.EMAIL_RE.finditer(text):
            findings.append({"type": "EMAIL", "span": m.span(), "value": m.group(0)})

        for m in self.PHONE_RE.finditer(text):
            # avoid treating short numbers as phone if they look like years etc.
            val = re.sub(r"[^0-9]", "", m.group(0))
            if len(val) >= 7:  # basic threshold
                findings.append({"type": "PHONE", "span": m.span(), "value": m.group(0)})

        for m in self.GPS_RE.finditer(text):
            findings.append({"type": "GPS", "span": m.span(), "value": m.group(0)})

        for m in self.NAME_RE.finditer(text):
            candidate = m.group(1)
            parts = candidate.split()
            if len(parts) != 2:
                continue
            first, last = parts
            # conservative: require both parts longer than 2 characters and not stopwords
            if len(first) <= 2 or len(last) <= 2:
                continue
            if first in self.NAME_STOPWORDS or last in self.NAME_STOPWORDS:
                continue
            findings.append({"type": "NAME", "span": m.span(1), "value": candidate})

        # Sort findings by start position so replacements don"t shift later spans
        findings.sort(key=lambda f: f["span"][0])
        return findings

    def _redact(self, text: str, findings: List[Dict[str, Any]]) -> str:
        if not findings:
            return text

        parts: List[str] = []
        last = 0
        for f in findings:
            s, e = f["span"]
            parts.append(text[last:s])
            parts.append(self.REDACTION_TOKENS.get(f["type"], "[REDACTED]"))
            last = e
        parts.append(text[last:])
        return "".join(parts)

    # Public logging API
    def log(self, user_id: Optional[str], message: str) -> bool:
        """Log a message respecting consent and audit levels.

        If user_id is provided, consent must have been granted via
        require_consent(user_id) or a ConsentRequiredError is raised.

        Returns True if a log entry was created, False otherwise (e.g. NONE level).
        """
        with self._lock:
            if self._audit_level == AuditLevel.NONE:
                return False

            if user_id is not None and user_id not in self._consent:
                raise ConsentRequiredError("Consent required to log messages for user")

            findings = self._detect_pii(message)
            redacted = self._redact(message, findings)

            entry_meta: Dict[str, Any] = {}
            if self._audit_level == AuditLevel.DIAG:
                # include hashes for correlation but never raw values
                hashes: Dict[str, List[str]] = {}
                for f in findings:
                    hashes.setdefault(f["type"], []).append(self._hash(f["value"]))
                entry_meta["pii_hashes"] = hashes

            entry = LogEntry(
                timestamp=datetime.utcnow().isoformat() + "Z",
                user_id=user_id,
                audit_level=self._audit_level,
                message=redacted,
                pii_count=len(findings),
                metadata=entry_meta,
            )
            self._logs.append(entry)
            return True

    def get_logs(self) -> List[LogEntry]:
        with self._lock:
            # return a shallow copy to avoid external mutation
            return list(self._logs)

    def clear_logs(self) -> None:
        with self._lock:
            self._logs.clear()


__all__ = ["PiiLogger", "AuditLevel", "ConsentRequiredError", "LogEntry"]

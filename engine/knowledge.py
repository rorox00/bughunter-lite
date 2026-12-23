# engine/knowledge.py
"""Generalized-tradecraft knowledge base for bughunter-lite.

Accumulates REUSABLE heuristics across engagements — keyed by tech stack, WAF,
and vuln class — so a lesson learned on one target speeds up the next. It stores
ONLY generalized tradecraft: a sanitizer rejects any entry carrying target-
identifying data (URLs, hostnames, IPs, emails, secrets/tokens), so one client's
data can never cross into another engagement. Stdlib only, no network.

Store: JSONL at $BH_KNOWLEDGE, else <repo>/knowledge/playbook.jsonl.
"""

import hashlib
import json
import os
import re
import time

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PATH = os.path.join(_REPO, "knowledge", "playbook.jsonl")

# Generic, non-target values that are fine to appear in a generalized lesson.
_IP_OK = {"169.254.169.254", "127.0.0.1", "0.0.0.0", "255.255.255.255", "::1"}
_HOST_OK = {"example.com", "example.org", "example.net", "example.edu",
            "localhost", "metadata.google.internal"}
_TLDS = ("com|net|org|io|gov|edu|co|ai|dev|app|cloud|internal|local|"
         "sg|uk|us|de|fr|jp|in|cn|ru|biz|info|xyz")

_RE_URL = re.compile(r"https?://\S+", re.I)
_RE_EMAIL = re.compile(r"\b[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
_RE_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_RE_HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:" + _TLDS + r")\b", re.I)
_RE_AWS = re.compile(r"AKIA[0-9A-Z]{16}")
_RE_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_RE_TOKEN = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")


def scrub_reason(text):
    """Return a string naming the first target-identifying token found, else None.

    This is the safety gate: anything that could tie a lesson to a specific
    target is refused so the KB stays generalized and confidential.
    """
    t = text or ""
    if _RE_URL.search(t):
        return "a URL"
    if _RE_EMAIL.search(t):
        return "an email address"
    if _RE_AWS.search(t):
        return "an AWS key"
    if _RE_JWT.search(t):
        return "a JWT"
    if _RE_TOKEN.search(t):
        return "a secret-like token"
    for m in _RE_IPV4.finditer(t):
        if m.group(0) not in _IP_OK:
            return "an IP address (%s)" % m.group(0)
    for m in _RE_HOST.finditer(t):
        if m.group(0).lower() not in _HOST_OK:
            return "a hostname (%s)" % m.group(0)
    return None


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    return [str(x) for x in v]


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            out = []
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
            return out
    except OSError:
        return []


def add(lesson, tech=None, waf=None, vuln_class=None, source="engagement", path=None):
    """Append one generalized lesson. Refuse (ValueError) anything with target data.

    Returns the lesson id, or the existing id if it is a duplicate.
    """
    path = path or DEFAULT_PATH
    lesson = (lesson or "").strip()
    if not lesson:
        raise ValueError("empty lesson")

    tech = _as_list(tech)
    classes = _as_list(vuln_class)
    # Gate the lesson AND every tag through the sanitizer.
    for blob in [lesson, waf or ""] + tech + classes:
        reason = scrub_reason(blob)
        if reason:
            raise ValueError("refused: lesson/tag contains %s — store generalized tradecraft only, never target data" % reason)

    lid = "L" + hashlib.sha1(lesson.encode("utf-8")).hexdigest()[:10]
    existing = {e.get("id") for e in _load(path)}
    if lid in existing:
        return lid  # dedup: same lesson text

    entry = {
        "id": lid,
        "lesson": lesson,
        "tech": [t.lower() for t in tech],
        "waf": (waf or "").lower() or None,
        "class": [c.lower() for c in classes],
        "source": source,
        "ts": time.time(),
    }
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return lid


def relevant(tech=None, classes=None, waf=None, limit=20, path=None):
    """Return lessons matching the detected stack/classes/waf (recent first).

    With no filters, returns the most recent lessons. A lesson with no tech/class
    tags is treated as generally applicable and always eligible.
    """
    path = path or DEFAULT_PATH
    tech = {t.lower() for t in _as_list(tech)}
    classes = {c.lower() for c in _as_list(classes)}
    waf = (waf or "").lower() or None

    out = []
    for e in _load(path):
        if not (tech or classes or waf):
            out.append(e)
            continue
        et = set(e.get("tech") or [])
        ec = set(e.get("class") or [])
        generally_applicable = not et and not ec
        hit = (
            generally_applicable
            or (tech and et & tech)
            or (classes and ec & classes)
            or (waf and e.get("waf") == waf)
        )
        if hit:
            out.append(e)
    out.sort(key=lambda e: e.get("ts", 0), reverse=True)
    return out[:limit]


def format_for_prompt(lessons):
    """Render lessons as compact markdown bullets for priming a hunt."""
    lines = []
    for e in lessons:
        tags = ",".join((e.get("tech") or []) + (e.get("class") or [])) or "general"
        lines.append("- [%s] %s" % (tags, e.get("lesson", "")))
    return "\n".join(lines)


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        kb = os.path.join(tmp, "playbook.jsonl")

        lid = add("Next.js apps frequently expose /_next/data/*.json; check it for data leakage.",
                  tech=["nextjs"], vuln_class="info-leak", path=kb)
        assert lid.startswith("L")
        # Dedup: same text -> same id, one entry.
        assert add("Next.js apps frequently expose /_next/data/*.json; check it for data leakage.",
                   tech=["nextjs"], path=kb) == lid
        assert len(_load(kb)) == 1

        # A generic non-target IP (cloud metadata) is allowed in the text.
        add("SSRF often reaches cloud metadata at 169.254.169.254; confirm before claiming impact.",
            vuln_class="ssrf", path=kb)
        # An untagged lesson is generally applicable to any engagement.
        add("Always diff a baseline vs a variant response before claiming a difference is a bug.",
            path=kb)

        # relevant() filtering.
        assert any("_next" in e["lesson"] for e in relevant(tech=["nextjs"], path=kb))
        assert not any("_next" in e["lesson"] for e in relevant(tech=["django"], path=kb))
        # class-tagged lesson surfaces for its class
        assert any("metadata" in e["lesson"] for e in relevant(classes=["ssrf"], path=kb))
        # untagged lesson surfaces regardless of the stack asked for
        assert any("baseline vs a variant" in e["lesson"] for e in relevant(tech=["django"], path=kb))

        # The sanitizer refuses any target-identifying data.
        for bad in [
            "IDOR at https://acme-corp.com/api/users/42 leaks PII",   # url
            "target host login.acme-corp.com has an open redirect",   # hostname
            "server 203.0.113.9 exposes /admin",                      # ip
            "admin contact was alice@acme-corp.com",                  # email
            "leaked key AKIAIOSFODNN7EXAMPLE in the JS bundle",       # aws key
        ]:
            try:
                add(bad, path=kb)
                raise AssertionError("sanitizer should have refused: %r" % bad)
            except ValueError:
                pass

        # Nothing forbidden leaked into the store.
        blob = open(kb, encoding="utf-8").read()
        for needle in ("acme-corp", "203.0.113.9", "alice@", "AKIA"):
            assert needle not in blob, needle

    print("knowledge.py self-test: PASS")

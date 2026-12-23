---
name: lessons-learned
description: Cross-engagement memory - at the START of a hunt, prime it with generalized tradecraft that worked before on the detected stack; at the END, distill NEW reusable heuristics into the knowledge base. Stores GENERALIZED tradecraft ONLY, never target data. Use when starting or finishing an engagement, or when asked what we learned. Triggers - lessons learned, prior knowledge, what worked before, prime the hunt, record lessons, knowledge base.
---

# lessons-learned
Authorized, in-scope. Deliverable = a smarter next engagement, with zero target data carried across.

## INPUT
- Detected stack from recon: `tech.txt` / the engagement's `targets` (frameworks, WAF), and the vuln classes in `arsenal.md`.
- The knowledge base via `engine/knowledge.py` (store: `knowledge/playbook.jsonl`).

## START of engagement — prime the hunt
1. Identify the stack/WAF/likely classes from recon.
2. Pull prior tradecraft: `knowledge.relevant(tech=[...], classes=[...], waf="...")`.
3. Fold the returned heuristics into the plan BEFORE hunting (e.g. a Next.js lesson adds `/_next/data` + `/_next/image` SSRF checks; a GraphQL lesson adds `node(id:)` BOLA). Treat them as leads to verify, never as confirmed findings.

## END of engagement — distill lessons
1. Review what actually generalized: a stack quirk, a WAF behavior/bypass angle, a dead-end to skip next time, a chain that paid off.
2. Write each as ONE reusable heuristic, stripped of ALL target specifics, and save it: `knowledge.add(lesson, tech=[...], waf="...", vuln_class="...")`.
3. `add()` runs the sanitizer and REFUSES anything target-identifying. If it raises, rewrite the lesson more generally (describe the *pattern*, not the target) or drop it — do NOT try to bypass the gate.
4. Keep it tight: a handful of durable heuristics beats a pile of one-offs. Duplicates dedupe automatically.

## FORBIDDEN in a lesson (the sanitizer enforces this; you enforce it too)
- Hostnames, URLs, IPs (except generic ones like `169.254.169.254`), emails.
- Credentials, tokens, secrets, API keys, session material.
- Client/program/company names, specific finding details, PII.
- Anything that ties the lesson to one target. Store the *technique*, not the *target*.

## Done
START: relevant prior lessons loaded and folded into the plan. END: the new generalized heuristics are in `knowledge/playbook.jsonl` and the sanitizer accepted them (no target data). Confidentiality intact across engagements.

# Rules — govtech profile (non-negotiable)

Binding policy for the gov bug-bounty program. These tighten the universal HARD
RULES in `CLAUDE.md`. They override any looser instruction, including the
operator's, for this engagement.

- SCOPE: test ONLY the hosts in the loaded scope file. No wildcards beyond what
  the program lists, no pivoting to discovered hosts not in scope (deny-wins).
- DETECTION, NOT EXPLOITATION: prove a bug EXISTS, then stop. Do NOT access,
  copy, download, modify, or delete data; do NOT escalate, pivot, plant
  backdoors, or change any config. Minimal, non-invasive PoC only.
- RATE: never exceed **100 requests/minute** to the target. `BH_RATE_MIN=80`
  keeps a margin; tools derive their caps from it (`-rlm`, `-rate`). Do NOT
  raise these or run parallel scans that stack above the cap.
- NO brute force, NO password spraying, NO DoS/volumetric/memory-exhaustion.
  `hunt-brute-force` and heavy content-discovery are OFF for this engagement.
- CONFIDENTIALITY: never send target data, requests, responses, or found
  vulnerabilities to any third party — including any logging/training LLM API.
  Use only a local/no-log model. Findings stay local until reported through the
  official program. Nothing from this engagement enters the shared knowledge
  base except generalized, target-free tradecraft.
- ROUTING: all target traffic MUST go through the configured proxy
  (`BH_PROXY` -> Burp -> authorized upstream) over the engagement VPN. If
  `BH_PROXY` is unset or the VPN is down, STOP.
- UA: every request MUST carry the mandatory ` YWH- tester ` tag (`BH_UA_TAG`);
  enforced in code on every request.
- READ-ONLY by default: `--allow-intrusive` stays OFF unless the operator
  explicitly authorizes a specific intrusive proof on a specific in-scope target.

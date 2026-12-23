# Rules — default profile (generic authorized engagement)

Binding policy for this engagement. These restate and may tighten the universal
HARD RULES in `CLAUDE.md`; they never loosen them. Copy this file to
`profiles/<program>-rules.md` and add the specific program's terms.

- SCOPE: test ONLY hosts in the loaded scope file (deny-wins). No pivoting to
  discovered hosts that are not in scope.
- DETECTION, NOT EXPLOITATION: prove a bug exists, then stop. No data access/
  copy/modify/delete, no escalation or pivoting. Minimal, non-invasive PoC only.
- RATE: `BH_RATE_MIN=60`/min by default. Respect the program's documented limit;
  never stack parallel scans above it.
- NO brute force, password spraying, or DoS/volumetric techniques. Heavy
  content-discovery is off unless this program explicitly allows it.
- READ-ONLY by default: `--allow-intrusive` only with explicit operator sign-off
  for a specific in-scope target.
- CONFIDENTIALITY: findings stay local until reported through the program; never
  send target data to any third party. Cross-engagement learning stores
  generalized tradecraft only (`knowledge/`), never target data.
- ROUTING: proxy optional for a generic program; if `BH_PROXY` is set, route all
  target traffic through it.

## Program specifics (fill in per program)

- Accepted-impact list: <what the program pays for>
- Explicit exclusions / out-of-scope: <...>
- Required UA tag / headers: <set BH_UA_TAG if any>
- Required routing / VPN: <if any>
- Disclosure / reporting channel: <official program only>

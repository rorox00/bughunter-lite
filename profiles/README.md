# Engagement profiles

One codebase, many programs. A **profile** is a pair of files that carry a
program's engagement-specific rules so nothing is hardcoded:

- `profiles/<name>.env` — the knobs the engine/tools read:
  `BH_RATE_MIN` (requests/min cap), `BH_UA`, `BH_UA_TAG` (mandatory tester tag,
  idempotently appended to every request; empty = none), `BH_PROXY`, and
  `BH_RULES` (path to the rules file below).
- `profiles/<name>-rules.md` — the program's binding policy, loaded by the
  agent (`hunt-orchestrator`). A profile may **tighten** the universal HARD
  RULES in `CLAUDE.md` but never loosen them.

## Run with a profile

```
scripts/with-profile.sh <name> python3 engine/engine.py --scope engagement.json
# e.g.
scripts/with-profile.sh govtech python3 engine/engine.py --scope engagement.json --hunt --mock
```

`with-profile.sh` sources `profiles/<name>.env` and then runs the command, so the
session throttle, tool rates, UA tag and proxy all take effect. To export into
your current shell instead: `eval "$(scripts/with-profile.sh govtech)"`.

## Included profiles

- **default** — safe generic authorized bug-bounty/pentest: polite 60/min, no
  mandatory UA tag, proxy optional, read-only. Start here for a new program.
- **govtech** — the YesWeHack-style gov program: 80/min, mandatory
  ` YWH- tester ` UA tag, Burp proxy over the engagement VPN required,
  detection-not-exploitation, no third-party disclosure.

## Add a new program

1. `cp profiles/default.env profiles/<name>.env` and set the program's rate, UA
   tag (if it requires one), and proxy.
2. `cp profiles/default-rules.md profiles/<name>-rules.md` and write that
   program's specific rules (accepted-impact list, exclusions, required routing).
3. Point `BH_RULES` in the `.env` at the new rules file.

Nothing program-specific belongs in the engine or the skills — only here.

# Knowledge base — generalized tradecraft only

`playbook.jsonl` is the agent's cross-engagement memory: reusable heuristics
keyed by tech stack, WAF, and vuln class, so a lesson learned on one target
speeds up the next. It is managed by `engine/knowledge.py` and the
`lessons-learned` skill.

## The hard rule

**Generalized tradecraft only — never target data.** A lesson may say
"Next.js → check `/_next/data`" or "this WAF filters CRLF, try X". It must NEVER
contain a hostname, URL, IP (other than generic ones like `169.254.169.254`),
email, credential, secret/token, client name, or a specific finding. One
client's data must not cross into another engagement.

`engine/knowledge.py` enforces this in code: `add()` runs every lesson and tag
through `scrub_reason()` and **refuses** (raises `ValueError`) anything that
looks target-identifying, so confidential data cannot land here even by mistake.

## Shape

One JSON object per line:

```json
{"id":"L…","lesson":"…heuristic…","tech":["nextjs"],"waf":null,"class":["ssrf"],"source":"seed","ts":…}
```

## Use

```python
import knowledge
# at engagement start — prime the hunt with what worked before on this stack
for e in knowledge.relevant(tech=["nextjs","graphql"], classes=["idor","ssrf"]):
    print(e["lesson"])
# at engagement end — record a NEW generalized lesson (refused if it has target data)
knowledge.add("…reusable heuristic…", tech=["nextjs"], vuln_class="ssrf")
```

The `lessons-learned` skill drives both ends of this automatically.

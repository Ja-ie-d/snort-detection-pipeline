# Snort Detection Pipeline

Network detection rules treated like software: version controlled, tested
against real Snort 3 on every push, and mapped to MITRE ATT&CK.

## How it works

1. `tests/traffic.py` generates labelled attack and harmless traffic.
2. `tests/detections.yml` states which rule must catch which attack, and which
   traffic it must ignore.
3. GitHub Actions replays all of it through Snort 3. A missed attack, a false
   alarm, an untested rule or a missing ATT&CK tag fails the build.

All traffic is synthetic and replayed from files. The tests attack nothing.

## Detections

| SID | Detects | ATT&CK | Must stay quiet on |
| --- | --- | --- | --- |
| 1000001 | TCP NULL scan | [T1046](https://attack.mitre.org/techniques/T1046/) | Normal browsing, a traffic spike, a SYN flood |

## Run it

You need Docker. The first build compiles Snort 3, so expect a long wait once.

```
docker compose run --rm lab
```

## Roadmap

- [x] Test pipeline and first detection
- [ ] SYN flood detection
- [ ] Wider rule set: brute force, DNS tunneling, web attacks
- [ ] SIEM integration, Sigma rules and a dashboard
- [ ] Cloud detections on AWS logs
- [ ] AI-assisted alert triage, measured against labelled alerts

## Lessons

Working notes for each stage are in [`lessons/`](lessons/).

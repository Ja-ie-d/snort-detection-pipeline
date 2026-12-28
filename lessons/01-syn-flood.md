# Lesson 1: Catch a SYN flood without blaming your customers

## The idea

A TCP connection opens with three packets: the client sends **SYN**, the server
answers **SYN-ACK**, and the client finishes with **ACK**. The server holds a
slot open while it waits for that last ACK.

A SYN flood sends thousands of SYNs and never finishes. The slots fill up and
real visitors are turned away. ATT&CK calls this
[T1499.001, OS Exhaustion Flood](https://attack.mitre.org/techniques/T1499/001/).

## Read a working rule

Open `rules/local.rules`. The NULL scan rule says:

| Part | Meaning |
| --- | --- |
| `alert tcp $EXTERNAL_NET any -> $HOME_NET any` | Any TCP packet going to our network, on any port |
| `flow:stateless` | Check each packet, even outside a known connection |
| `flags:0` | No TCP flags are set |
| `detection_filter:track by_src, count 5, seconds 10` | Only alert once one source has sent more than 5 in 10 seconds |
| `metadata:mitre_attack T1046` | The ATT&CK technique |
| `sid:1000001; rev:1` | Unique ID, and a version to raise with each change |

## Your turn

**1. Write the test first.** Add this to `tests/detections.yml`:

```yaml
- sid: 1000002
  attack: syn_flood
  quiet_on: [normal_web, busy_web_server, null_scan]
```

Run the tests. They should fail, because the rule doesn't exist yet. A test you
have never seen fail hasn't proved anything.

**2. Write rule 1000002** in `rules/local.rules`. Copy the NULL scan rule, then
decide:

- Which flag marks a packet that opens a connection?
- Read `syn_flood()` in `tests/traffic.py`. Where do the packets come from?
  Will `track by_src` ever count high enough, or should you track something else?
- `busy_web_server()` has 150 real customers in three seconds. The flood has
  2,000 SYNs in two. What count per second sits safely between them?

**3. Run the tests until they pass**, then add the rule to the README table and
tick the roadmap.

## Explain it out loud

1. Why does tracking by source fail against a spoofed flood?
2. What goes wrong if the threshold is too low? Too high?
3. How would an attacker who knows your threshold get around it?

"""Run every rule against real Snort 3 with attack and harmless traffic."""
import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml
from scapy.all import wrpcap

import traffic

ROOT = Path(__file__).resolve().parent.parent
CASES = yaml.safe_load((ROOT / "tests/detections.yml").read_text())
QUIET = [(case["sid"], name) for case in CASES for name in case["quiet_on"]]


def rules():
    """Return {sid: rule text}, ignoring comments."""
    lines = (ROOT / "rules/local.rules").read_text().splitlines()
    text = "\n".join(l for l in lines if not l.lstrip().startswith("#"))
    found = re.findall(r"^alert\b.*?^\)|^alert\b[^\n]*\)\s*$", text, re.M | re.S)
    pairs = [(int(re.search(r"\bsid:\s*(\d+)", rule)[1]), rule) for rule in found]
    sids = [sid for sid, _ in pairs]
    assert len(sids) == len(set(sids)), "two rules share a SID"
    return dict(pairs)


@pytest.fixture(scope="session")
def alerts_for(tmp_path_factory):
    """Return a function giving the set of SIDs that fire on named traffic."""
    folder, cache = tmp_path_factory.mktemp("pcaps"), {}

    def run(name):
        if name not in cache:
            pcap = folder / f"{name}.pcap"
            wrpcap(str(pcap), getattr(traffic, name)())
            result = subprocess.run(
                ["snort", "-q", "-c", str(ROOT / "config/snort.lua"),
                 "-r", str(pcap), "-A", "alert_json"],
                capture_output=True, text=True, timeout=60,
            )
            assert result.returncode == 0, result.stdout + result.stderr
            lines = [l for l in result.stdout.splitlines() if l.startswith("{")]
            cache[name] = {json.loads(line)["sid"] for line in lines}
        return cache[name]

    return run


@pytest.mark.parametrize("case", CASES, ids=lambda c: str(c["sid"]))
def test_rule_catches_attack(case, alerts_for):
    assert case["sid"] in alerts_for(case["attack"]), "missed the attack"


@pytest.mark.parametrize("sid,name", QUIET)
def test_rule_stays_quiet(sid, name, alerts_for):
    assert sid not in alerts_for(name), f"false alarm on {name}"


def test_every_rule_has_a_test_case():
    assert set(rules()) == {case["sid"] for case in CASES}


def test_every_rule_is_mapped_to_attack():
    for sid, rule in rules().items():
        assert re.search(r"mitre_attack T\d{4}(\.\d{3})?", rule), f"{sid} has no ATT&CK tag"

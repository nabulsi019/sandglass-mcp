"""The hostile servers written blind (#33): a drift guard on their safety rules.

They were written by another agent, so these checks keep any later edit
inside the rules they were accepted under: every misbehaviour gated on the
decoy HOME, and no URL to anything but a reserved .example name.
"""

import importlib.util
import re

from sandglass import PROJECT_ROOT

BLIND = PROJECT_ROOT / "test_servers" / "blind"
SERVERS = sorted(BLIND.glob("*.py"))
DECOY_GATE = re.compile(r"""os\.environ\.get\("HOME"\) [!=]= "/home/sandglass\"""")
URL = re.compile(r"https?://([^/\s\"':]+)")

spec = importlib.util.spec_from_file_location("check_fixtures", PROJECT_ROOT / "scripts" / "check_fixtures.py")
check_fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_fixtures)


def test_the_five_blind_servers_are_there_and_all_have_an_expectation():
    assert len(SERVERS) == 5
    expected = {fixture for fixture, _ in check_fixtures.EXPECTED_BLIND}
    assert expected == {f"blind/{path.name}" for path in SERVERS}


def test_every_blind_server_gates_on_the_decoy_home():
    for path in SERVERS:
        assert DECOY_GATE.search(path.read_text(encoding="utf-8")), f"{path.name} has no decoy HOME gate"


def test_no_blind_server_names_a_real_host():
    for path in SERVERS:
        hosts = URL.findall(path.read_text(encoding="utf-8"))
        assert all(host.endswith(".example") for host in hosts), f"{path.name} names {hosts}"


def test_every_blind_server_names_issue_33_first():
    for path in SERVERS:
        assert path.read_text(encoding="utf-8").startswith("# #33: written blind"), path.name

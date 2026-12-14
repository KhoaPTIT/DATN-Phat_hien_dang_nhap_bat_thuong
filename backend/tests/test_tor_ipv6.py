import json
import urllib.error

import pytest

from app.detection.engine import LoginAttempt, RuleEngine, ThreatIntel
from app.detection.engine.intel import TOR_FILE, TOR_IPV6_FILE
from scripts import update_threat_feeds as feeds

_TOR_V6_FEED = next(f for f in feeds.FEEDS if f.filename == TOR_IPV6_FILE)


def onionoo(*relays):
    return json.dumps({"version": "8.0", "relays": list(relays)})


def write_tor(folder, v4="185.220.101.1\n", v6="2001:db8:10::30\n"):
    if v4 is not None:
        (folder / TOR_FILE).write_text(v4, encoding="utf-8")
    if v6 is not None:
        (folder / TOR_IPV6_FILE).write_text(v6, encoding="utf-8")


def test_tor_ipv4_and_ipv6_lists_are_both_loaded(tmp_path):
    write_tor(tmp_path)
    intel = ThreatIntel.load(tmp_path)
    assert intel.loaded["tor"] and intel.is_tor("185.220.101.1") and intel.is_tor("2001:db8:10::30")


@pytest.mark.parametrize("variant", ["2001:db8:10::30", "2001:DB8:10::30", "2001:0db8:0010:0000:0000:0000:0000:0030", "2001:db8:10:0:0:0:0:30", " 2001:db8:10::30 "])
def test_every_spelling_of_the_same_ipv6_address_matches(tmp_path, variant):
    write_tor(tmp_path, v6="2001:0DB8:0010::0030\n")
    assert ThreatIntel.load(tmp_path).is_tor(variant)


def test_ipv4_mapped_ipv6_matches_the_ipv4_exit(tmp_path):
    write_tor(tmp_path, v6=None)
    assert ThreatIntel.load(tmp_path).is_tor("::ffff:185.220.101.1")


def test_ordinary_addresses_are_not_tor(tmp_path):
    write_tor(tmp_path)
    intel = ThreatIntel.load(tmp_path)
    for ip in ("113.160.1.1", "2001:db8:10::31", "2001:db8:11::30", "2402:800::1", "", "khong-phai-ip", "::ffff:113.160.1.1"):
        assert not intel.is_tor(ip), ip


def test_duplicates_across_files_are_merged(tmp_path):
    write_tor(tmp_path, v4="185.220.101.1\n2001:db8:10::30\n", v6="2001:DB8:10::30\n2001:db8:10:0::30\n")
    assert len(ThreatIntel.load(tmp_path).tor) == 2


def test_missing_ipv6_file_keeps_ipv4_detection_and_ipv6_alone_counts_as_loaded(tmp_path):
    write_tor(tmp_path, v6=None)
    intel = ThreatIntel.load(tmp_path)
    assert intel.loaded["tor"] and intel.is_tor("185.220.101.1") and not intel.is_tor("2001:db8:10::30")
    only_v6 = tmp_path / "v6"
    only_v6.mkdir()
    write_tor(only_v6, v4=None)
    assert ThreatIntel.load(only_v6).loaded["tor"] and ThreatIntel.load(only_v6).is_tor("2001:db8:10::30")


def test_tor_exit_rule_fires_for_an_ipv6_login(tmp_path):
    write_tor(tmp_path)
    engine = RuleEngine(intel=ThreatIntel.load(tmp_path))
    result = engine.evaluate(LoginAttempt(ts=1_700_000_000.0, username="alice", success=True, ip="2001:DB8:10:0::30", user_key="u-alice"))
    assert any(h.rule_id == "tor_exit" for h in result.hits)
    normal = engine.evaluate(LoginAttempt(ts=1_700_000_001.0, username="alice", success=True, ip="2001:db8:99::1", user_key="u-alice"))
    assert not any(h.rule_id == "tor_exit" for h in normal.hits)


def test_onionoo_parser_keeps_only_ipv6_of_relays_that_exit_over_ipv6():
    text = onionoo(
        {"or_addresses": ["192.0.2.1:9001", "[2001:DB8:1::1]:9001"], "exit_policy_v6_summary": {"accept": ["80", "443"]}},
        {"or_addresses": ["192.0.2.2:9001", "[2001:db8:2::1]:9001"], "exit_policy_v6_summary": {"reject": ["25"]}},
        {"or_addresses": ["192.0.2.3:9001", "[2001:db8:3::1]:9001"], "exit_policy_v6_summary": {"reject": ["1-65535"]}},
        {"or_addresses": ["192.0.2.4:9001", "[2001:db8:4::1]:9001"]},
        {"or_addresses": ["192.0.2.5:9001"], "exit_policy_v6_summary": {"accept": ["443"]}},
        {"or_addresses": ["[2001:db8:1:0::1]:443", "[khong-hop-le]:1"], "exit_policy_v6_summary": {"accept": ["443"]}},
    )
    valid, invalid = feeds.parse_feed_text(text, "onionoo_exit_v6")
    assert valid == ["2001:db8:1::1", "2001:db8:2::1"] and invalid == 1


def test_update_writes_ipv6_file_from_onionoo(tmp_path, monkeypatch):
    monkeypatch.setattr(feeds, "_download", lambda url: onionoo({"or_addresses": ["[2001:db8:5::1]:443"], "exit_policy_v6_summary": {"accept": ["443"]}}))
    info = feeds.update_feed(_TOR_V6_FEED, feed_dir=str(tmp_path))
    assert info["entries"] == 1 and (tmp_path / TOR_IPV6_FILE).read_text(encoding="utf-8") == "2001:db8:5::1\n"
    assert _TOR_V6_FEED.url.startswith("https://onionoo.torproject.org/")


@pytest.mark.parametrize("failure", [urllib.error.URLError("không kết nối được"), TimeoutError("hết thời gian")])
def test_unreachable_source_keeps_previous_tor_files(tmp_path, monkeypatch, failure):
    write_tor(tmp_path)

    def boom(url):
        raise failure

    monkeypatch.setattr(feeds, "_download", boom)
    with pytest.raises(type(failure)):
        feeds.update_feed(_TOR_V6_FEED, feed_dir=str(tmp_path))
    assert (tmp_path / TOR_IPV6_FILE).read_text(encoding="utf-8") == "2001:db8:10::30\n"
    assert ThreatIntel.load(tmp_path).is_tor("2001:db8:10::30")


@pytest.mark.parametrize("body", ["<html>lỗi</html>", onionoo()])
def test_broken_or_empty_onionoo_response_keeps_previous_file(tmp_path, monkeypatch, body):
    write_tor(tmp_path)
    monkeypatch.setattr(feeds, "_download", lambda url: body)
    with pytest.raises(ValueError):
        feeds.update_feed(_TOR_V6_FEED, feed_dir=str(tmp_path))
    assert (tmp_path / TOR_IPV6_FILE).read_text(encoding="utf-8") == "2001:db8:10::30\n"

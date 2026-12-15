"""The subscription usage guard (usage_guard.py): what counts, when it stops, when it forgets."""
from repomap.usage_guard import UsageGuard, parse_share


def test_share_parsing():
    assert parse_share(None) == 0.8 and parse_share("80") == 0.8 and parse_share("75%") == 0.75 and parse_share(0.9) == 0.9
    assert parse_share("0") is None and parse_share("100") is None


def test_only_the_five_hour_and_seven_day_windows_count(tmp_path):
    g = UsageGuard(0.8, tmp_path / "u.json")
    g.observe({"type": "rate_limit_event", "rate_limit_info": {"rateLimitType": "overage", "utilization": 0.99}})
    assert g.blocked() == ""
    g.observe({"rateLimitType": "seven_day", "utilization": 0.81, "resetsAt": 4102444800})
    assert "seven-day window is at 81%" in g.blocked()


def test_per_window_objects_and_a_rejected_status_are_read(tmp_path):
    g = UsageGuard(0.8, None)
    g.observe({"rateLimitType": "five_hour", "utilization": 0.3, "seven_day": {"utilization": 0.5}})
    assert g.blocked() == "" and g.windows["seven_day"]["utilization"] == 0.5
    g.observe({"rateLimitType": "five_hour", "status": "rejected"})
    assert "five-hour" in g.blocked()


def test_a_window_past_its_reset_is_forgotten(tmp_path):
    t = [1000.0]
    g = UsageGuard(0.8, tmp_path / "u.json", now=lambda: t[0])
    g.observe({"rateLimitType": "five_hour", "utilization": 0.95, "resetsAt": 2000})
    assert g.blocked()
    t[0] = 2001.0
    assert g.blocked() == ""


def test_the_guard_can_be_turned_off():
    g = UsageGuard(None, None)
    g.observe({"rateLimitType": "five_hour", "utilization": 0.99})
    assert g.blocked() == ""

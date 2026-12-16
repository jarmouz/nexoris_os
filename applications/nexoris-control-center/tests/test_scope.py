import pytest

from nexoris_cc.scope import Scope, ScopeError, parse_entry


@pytest.mark.parametrize("text, kind, value", [
    ("10.0.0.5", "ip", "10.0.0.5"),
    ("10.0.0.0/24", "cidr", "10.0.0.0/24"),
    ("10.0.0.7/24", "cidr", "10.0.0.0/24"),        # host bits normalised
    ("2001:db8::1", "ip", "2001:db8::1"),
    ("2001:db8::/64", "cidr", "2001:db8::/64"),
    ("Example.COM.", "domain", "example.com"),
    ("*.example.com", "wildcard", "*.example.com"),
    ("https://app.example.com/login", "url", "https://app.example.com/login"),
])
def test_parse_valid(text, kind, value):
    e = parse_entry(text)
    assert (e.kind, e.value) == (kind, value)


@pytest.mark.parametrize("text", [
    "", "  ", "10.0.0.0/8", "0.0.0.0/0", "::/0", "224.0.0.1", "239.1.1.0/24", "999.1.1.1", "10.0.0.1 10.0.0.2",
    "not a host", "localhost", "-bad-.example.com", "http://", "ftp://example.com", "a;rm -rf /",
])
def test_parse_invalid(text):
    with pytest.raises(ScopeError):
        parse_entry(text)


def test_wide_range_requires_confirmation():
    with pytest.raises(ScopeError, match="confirm"):
        parse_entry("10.0.0.0/8")
    assert parse_entry("10.0.0.0/8", allow_wide=True).kind == "cidr"
    # Exclusions may be wide without confirmation.
    assert parse_entry("10.0.0.0/8", in_scope=False).kind == "cidr"


def make_scope():
    return Scope([
        parse_entry("203.0.113.0/24"),
        parse_entry("*.acme.example"),
        parse_entry("acme.example"),
        parse_entry("https://portal.partner.example/app"),
        parse_entry("203.0.113.250", in_scope=False),
        parse_entry("vpn.acme.example", in_scope=False),
    ])


@pytest.mark.parametrize("target, allowed", [
    ("203.0.113.10", True),
    ("203.0.113.250", False),          # excluded wins
    ("203.0.114.1", False),
    ("www.acme.example", True),
    ("deep.sub.acme.example", True),
    ("acme.example", True),
    ("vpn.acme.example", False),       # excluded wins over wildcard
    ("evilacme.example", False),       # suffix without dot boundary
    ("acme.example.attacker.test", False),
    ("https://www.acme.example/x", True),
    ("https://portal.partner.example/app/page", True),
    ("https://portal.partner.example/other", False),
    ("portal.partner.example", False),  # URL scope does not grant the whole host
    ("", False),
])
def test_scope_check(target, allowed):
    assert make_scope().is_allowed(target) is allowed


def test_empty_scope_denies_everything():
    assert Scope().check("10.0.0.1") == (False, "not in the authorised scope")

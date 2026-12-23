from vpn_bypass_manager.core.models import DomainRule
from vpn_bypass_manager.core.validator import (
    find_rule_conflict,
    normalize_and_validate_domain,
    parse_domain_batch,
)


def test_normalize_valid_domains_and_urls():
    assert normalize_and_validate_domain("  HTTPS://EMS.SBU.AC.IR/login?x=1 ").normalized == "ems.sbu.ac.ir"
    assert normalize_and_validate_domain("lms1.sbu.ac.ir:443/").normalized == "lms1.sbu.ac.ir"
    r = normalize_and_validate_domain("*.example.com")
    assert r.valid and r.normalized == "example.com" and r.stripped_wildcard


def test_reject_invalid_inputs():
    for bad in ("", "   ", "192.168.1.1", "localhost", "bad domain.com", "http://10.0.0.1", "-bad.com", "a.123"):
        res = normalize_and_validate_domain(bad)
        assert not res.valid, f"Expected invalid for {bad}"
        assert res.error


def test_conflict_detection():
    rules = [DomainRule(domain="sbu.ac.ir", include_subdomains=True)]
    assert find_rule_conflict("sbu.ac.ir", True, rules)[0] == "duplicate"
    assert find_rule_conflict("ems.sbu.ac.ir", True, rules)[0] == "covered"

    rules2 = [DomainRule(domain="ems.sbu.ac.ir", include_subdomains=False)]
    assert find_rule_conflict("sbu.ac.ir", True, rules2)[0] == "covers"
    assert find_rule_conflict("lms1.sbu.ac.ir", True, rules2)[0] is None


def test_batch_parsing():
    raw = """
    # comment
    ems.sbu.ac.ir
    lms1.sbu.ac.ir, lms2.sbu.ac.ir;lms3.sbu.ac.ir
    """
    assert parse_domain_batch(raw) == [
        "ems.sbu.ac.ir",
        "lms1.sbu.ac.ir",
        "lms2.sbu.ac.ir",
        "lms3.sbu.ac.ir",
    ]

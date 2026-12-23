import logging
from vpn_bypass_manager.core.logger import redact_text, setup_logger
from vpn_bypass_manager.core.registry import DomainRegistry


def test_registry_crud_and_persistence(tmp_path):
    reg = DomainRegistry(data_dir=tmp_path)
    r1 = reg.add_rule("https://ems.sbu.ac.ir/", include_subdomains=True, label="SBU")
    assert r1.domain == "ems.sbu.ac.ir"
    assert len(reg.enabled_rules()) == 1

    reg.toggle_rule(r1.id)
    assert len(reg.enabled_rules()) == 0

    reg.update_rule(r1.id, "lms1.sbu.ac.ir", False, "LMS1", True)
    reloaded = DomainRegistry(data_dir=tmp_path)
    assert len(reloaded.rules) == 1
    assert reloaded.rules[0].domain == "lms1.sbu.ac.ir"
    assert not reloaded.rules[0].include_subdomains

    reloaded.remove_rule(r1.id)
    assert len(reloaded.rules) == 0


def test_import_export_roundtrip(tmp_path):
    reg = DomainRegistry(data_dir=tmp_path)
    reg.add_rule("ems.sbu.ac.ir", True, "SBU")
    exported = reg.export_rules_json()

    reg2 = DomainRegistry(data_dir=tmp_path / "other")
    added, skipped, errors = reg2.import_rules(exported)
    assert added == 1 and skipped == 0 and errors == []
    added2, skipped2, _ = reg2.import_rules("ems.sbu.ac.ir\nlms2.sbu.ac.ir")
    assert added2 == 1 and skipped2 == 1


def test_logger_redacts_secrets(tmp_path):
    msg = "Authorization: Bearer abc123.def456 token=supersecret vless://uuid@host:443?type=ws"
    red = redact_text(msg)
    assert "abc123" not in red
    assert "supersecret" not in red
    assert "uuid@host" not in red

    logger = setup_logger(tmp_path / "logs")
    logger.info("X-Local-Token=secret999")
    for h in logger.handlers:
        h.flush()
    log_txt = (tmp_path / "logs" / "app.log").read_text(encoding="utf-8")
    assert "secret999" not in log_txt

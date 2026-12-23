# Contributing

Thank you for contributing to **VPN Bypass Manager**.

## Safety Rules
1. **Never commit secrets or personal data:** No API tokens, `local-api.token`, VPN subscription URIs, `guiNConfig.json`, `registry.json`, logs, or backups.
2. **Never disrupt live networking in tests:** All automated tests must use isolated temporary directories (`tmp_path`) and mocks.
3. **Preserve Persian RTL quality:** Use logical alignment, keep `letter-spacing: 0` on Persian text, isolate IPs/domains/paths with LTR direction (`\u2066...\u2069` or `Qt.LayoutDirection.LeftToRight`), and avoid emoji icons (use the bundled Microsoft Fluent SVG icons).
4. **Least privilege:** Never request UAC elevation unless a specific action (such as restarting an elevated `v2rayN` process) requires it.

## Local Development & Testing
```powershell
pip install -e . pytest
python -m pytest -v
python scripts/benchmark_suite.py
```

## Building Installer & Portable ZIP
```powershell
pyinstaller VPNBypassManager.spec --noconfirm --clean
"C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\VPNBypassManager.iss
```

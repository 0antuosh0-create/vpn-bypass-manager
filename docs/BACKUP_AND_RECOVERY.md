# Backup and Recovery Guide

## Storage Location

All application data, backups, and redacted logs are stored locally in:

```text
%LOCALAPPDATA%\VPNBypassManager\
├── registry.json          # Source-of-truth domain rules, managed tokens, settings, operation log
├── logs\app.log           # Rotating operational log (sensitive tokens/URLs redacted)
└── backups\
    └── <timestamp>_baseline|snapshot\
        ├── manifest.json            # Metadata + SHA-256 checksums for every backed-up file
        ├── registry_snapshot.json   # Exact registry state at backup time
        ├── 00_arman_vpn_config.json
        └── 01_v2rayn_guiNDB.db ...
```

## Automatic Safeguards

1. **Initial Baseline:** On first launch, existing bypass rules from Arman VPN and v2rayN (such as the Shahid Beheshti University domains) are imported into `registry.json` and a `[پایه اولیه]` baseline snapshot is saved without modifying live VPN configs.
2. **Pre-Change Snapshot:** Before every sync or restore operation, the exact current files are copied into a new snapshot directory and hashed with SHA-256.
3. **Atomic Writes & Automatic Rollback:** Configuration files are written to temporary files and swapped via `os.replace`. If an adapter fails during sync, its backed-up files are automatically restored.

## Recovery Workflows

- **Undo Latest Change (`بازگردانی آخرین تغییر`):** Restores both the VPN client configuration files and `registry.json` to the state captured before the latest operation.
- **Restore Individual Client:** In **Backups & Recovery**, click `Arman VPN` or `v2rayN` on any snapshot row to restore only that client's files without affecting other clients.
- **Full Snapshot Restore (`بازیابی کامل`):** Restores all backed-up client files and the domain registry from the selected snapshot.
- **Export ZIP (`خروجی کامل (ZIP)`):** Packages `registry.json` and the entire `backups/` directory into a single portable archive.
- **Manual Emergency Restore:** If needed outside the app, copy any backed-up file from `%LOCALAPPDATA%\VPNBypassManager\backups\<id>\` back to its `original_path` listed in `manifest.json`.

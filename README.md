# Linux hardening and file integrity monitoring

> **Study notes** · Based on the walkthrough by [Lachiecodes/Securing-and-Hardening-a-Linux-System](https://github.com/Lachiecodes/Securing-and-Hardening-a-Linux-System). Observations below refer to that exercise.

How can an administrator tell whether a protected configuration file has changed? This lab uses Tripwire to compare a Linux system with a recorded baseline.

```mermaid
flowchart TD
    A["Baseline"] --> B["File change"] --> C["Integrity report"]
```

## File integrity exercise

1. Record a baseline for files within the monitoring policy.
2. Make a deliberate test change under `/etc`.
3. Run the integrity check and compare the report with the expected change.

Tripwire flagged the change. This establishes that the selected file was covered and that the check detected the modification. The report alone cannot establish who changed the file or whether the change was authorized.

Before accepting a new baseline, I would compare the change with the expected maintenance record and review any unexpected differences.

## Related controls in the walkthrough

| Area | Purpose |
| --- | --- |
| OpenSSH, boot loader and administrative privileges | Limit access and separate routine tasks from elevated operations |
| rkhunter, chkrootkit and ClamAV | Review the host for possible signs of unwanted software |
| dm-crypt, LUKS and GnuPG | Explore protection of stored data at disk and file level |

These exercises address different risks. A successful file integrity check cannot establish whole-system protection, malware absence or fleet-wide coverage.

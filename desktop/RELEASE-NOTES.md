# VPN Share 2.0.0 preview 11

- Standalone Windows x64 VPNShare.exe, no ZIP required.
- Multi-size VPN Share icon embedded in the EXE, window and notification tray; no branded device imagery.
- Recognize complete split IPv4 route sets instead of a single /1; show uncertain VPN coverage separately.
- Configure ICS uses the current adapter selection; a separate manual confirmation permits active IPv4 TUNs with unverified route coverage, including possible Happ configurations. Automatic recovery remains restricted to full route coverage.
- Tolerant read-only ICS status for stale Windows device entries, but fail closed on incomplete ICS enumeration when modifying sharing.
- Correct UTF-8/OEM decoding for localized PktMon status, avoid repeated log spam, retry snapshot file replacement.
- Retry each loopback port using a fresh listener and report actual binding errors.
- Client-side IP, DNS and IPv6 verification still required. Real Happ/Quest hardware tests not performed in CI.

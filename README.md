# AMISATOXDEV-OG AntiRAT CLI v2.2

Audit-first Windows triage utility. Run the BAT and companion PS1 from the same directory; the BAT requests elevation and installs the PS1 under `%ProgramData%\AmiSatoxDev-AntiRAT`.

## v2.2 improvements
- Checks running `svchost.exe`, `scvhost.exe`, and `svch0st.exe` processes.
- Audits Run/RunOnce registry startup entries, both Startup folders, scheduled-task actions, and service executable paths.
- Searches common writable folders for `svchost.exe` outside standard Windows locations.
- `rnicrosoft` and `client-build` directory names are logged as review-only indicators, not treated as malware.
- Avoids broad `Microsoft*` filename matching, reducing false positives from legitimate Microsoft/Visual Studio/CapCut files.
- Requires explicit per-file confirmation before stopping a process by exact executable path and moving that exact file to quarantine.
- Does not bulk-delete folders, user data, services, tasks, or unrelated startup entries.

## Important
A suspicious path or unsigned file is not conclusive proof of malware. Review signatures, file origin, hash, and Defender findings. Scheduled-task/service persistence is reported, not automatically removed. Quarantine is reversible; this tool is not a guarantee of complete malware removal.

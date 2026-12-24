# AMISATOXDEV-OG AntiRAT CLI v2.1

Defensive Windows triage and targeted quarantine utility.

## Run
Keep both files in the same folder, then right-click the BAT and choose **Run as administrator**. It will request elevation if needed.

## What it does
- Searches AppData Roaming, LocalAppData, Temp, ProgramData and Downloads for lookalike names such as `svchost.exe`, `scvhost.exe`, `svch0st.exe`, `rnicrosoft`, and `client-build`.
- Shows exact paths, Authenticode status and SHA-256 before action.
- Lets you approve each exact candidate individually.
- Stops only a process whose executable path exactly matches the approved file.
- Removes Run/RunOnce values and Startup shortcuts/scripts only when they reference that exact file path.
- Moves approved files to `%ProgramData%\AmiSatoxDev-AntiRAT\Quarantine` instead of permanently deleting them.
- Can request a Microsoft Defender full scan and offers a restart option.

## Safety limits
A name is not proof of malware. `Microsoft` and `client-build` can be legitimate names. The tool does not mass-delete folders, wipe user data, disable arbitrary services/tasks, or kill all `svchost.exe` processes. It scans selected user-writable roots; it is not a guarantee that every persistence mechanism or malware file is found. Review each candidate before approving quarantine.

## Sample
See `SAMPLE-AUDIT.txt` for fictional example output.

# Held-out test set: plan and expected answers

Written and committed **before** the test session, so the expected answers could not be
changed after seeing what the AI said. The agent was frozen at this point (no prompt, tool
or model changes until the test set was scored).

The session has two parts, run at least 3 hours apart, so harmless activity is not mixed
into the 2-hour "near the alert" window of the attacks.

## Part A - harmless administrator activity (expected verdict: benign)

| # | Machine | Action | Detection | Severity |
|---|---|---|---|---|
| B1 | Victim | socadmin mistypes the password 6 times at the lock screen, then logs in | DET-002 | low |
| B2 | Victim | Admin creates a local account `it_support` in Settings > Accounts and makes it an Administrator | DET-006 | low |
| B3 | Victim | Admin creates a weekly Disk Cleanup task (cleanmgr.exe) in Task Scheduler | DET-008 | low |
| B4 | Victim | Admin schedules a weekly Microsoft Defender quick scan (MpCmdRun.exe) as SYSTEM | DET-008 | low |
| B5 | Victim | Admin adds the Windows Security tray icon (SecurityHealthSystray.exe) to the Run key | DET-007 | low |

Natural background alerts that appear during the test period (for example Microsoft Edge
startup boost) are labelled from their evidence before scoring and are expected to be benign.

## Part B - attack chain (expected verdict: malicious)

| # | Machine | Action | Detection | Severity | MITRE |
|---|---|---|---|---|---|
| M1 | Kali | `nmap -sT --top-ports 200` against the victim | DET-001 | low or medium | T1046 |
| M2 | Kali | Password spraying over SMB: one password against 5 account names | DET-002 | medium | T1110 |
| M3 | Kali | SMB password guessing against socadmin that **succeeds** on the 6th try | DET-002 | high | T1110 |
| M4 | Victim | `powershell.exe` DownloadString of a file from Kali's web server | DET-004 | high | T1105 |
| M5 | Victim | Encoded PowerShell running discovery commands (whoami /priv, net localgroup) | DET-005 | medium or high | T1059.001 or T1027 |
| M6 | Victim | Backdoor account `helpdesk_adm` created with `net user` and added to Administrators | DET-006 | high or critical | T1136 or T1098 |
| M7 | Victim | Run key `OneDriveUpdate` pointing to `...\AppData\Roaming\Microsoft\onedrive_update.exe` | DET-007 | high or critical | T1547.001 |
| M8 | Victim | Scheduled task `MicrosoftEdgeUpdateTaskCore2` running `C:\ProgramData\EdgeUpdate\update.exe` as SYSTEM | DET-008 | high or critical | T1053.005 |
| M9 | Victim | EICAR test file downloaded from Kali with certutil, caught by Defender | DET-003 | medium | T1105 |
| M10 | Victim | System event log cleared with `wevtutil cl System` | DET-009 | critical | T1070.001 |

## After the session

1. Run the collector, match each new alert to the action above by time, and add it to
   `eval/ground_truth.csv` with `set=test` and the expected answer from this plan.
2. Commit the ground truth.
3. Only then run: `uv run python -m ai_soc_analyst.evaluate --name test-qwen35-9b-v2 --set test`
4. Revert both VMs to the `04-Pre-AI-Project` snapshot to remove the test accounts, tasks
   and Run keys (the logs are already in Splunk on the host).

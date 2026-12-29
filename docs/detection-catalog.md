# Detection Catalog

Each entry: the ATT&CK technique executed with Atomic Red Team on the Windows 11
endpoint, the telemetry source that captured it, and the Wazuh rule that fired.
Status reflects what was **actually verified** in this environment — confirmed
against `alerts.json` (the manager's source of truth), not assumed.

| # | Technique | Tactic | Atomic test | Data source | Wazuh rule | Level | Status |
|---|-----------|--------|-------------|-------------|------------|-------|--------|
| 1 | **T1136.001** Create Account | Persistence | `T1136.001-4` (net user /add) | Windows Security 4720 / 4738 | `60109`, `60110` (built-in) | 8 | ✅ Confirmed |
| 2 | **T1033** System Owner/User Discovery | Discovery | `T1033-1` (whoami) | Sysmon Event 1 | `100100` (custom) | 5 | ✅ Confirmed |
| 3 | **T1082** System Information Discovery | Discovery | `T1082-1` (systeminfo) | Sysmon Event 1 | `100100` (custom) | 5 | ✅ Confirmed |
| 4 | **T1016** Network Config Discovery | Discovery | `T1016-1` (ipconfig / nbtstat) | Sysmon Event 1 | `100100` (custom) | 5 | ✅ Confirmed |
| 5 | *(behavioural)* Recon burst | Discovery | 4+ discovery cmds / 2 min | Correlation of Sysmon Event 1 | `100101` (custom) | 10 | ✅ Confirmed |
| 6 | **T1053.005** Scheduled Task | Persistence | `T1053.005-1` (schtasks /create) | Sysmon Event 1 | `100103` (custom) | 8 | ✅ Confirmed |
| 7 | **T1070.001** Clear Windows Event Logs | Defense Evasion | `wevtutil cl` (direct + cmd) | Sysmon Event 1 | `100104` (custom) | 12 | ✅ Confirmed |
| 8 | **T1003.002** Dump SAM | Credential Access | `T1003.002-1` (reg save SAM/SYSTEM/SECURITY) | Sysmon Event 1 | `100105` (custom) | 12 | ✅ Confirmed |
| 9 | **T1547.001** Registry Run Keys | Persistence | `T1547.001-1` (reg add Run) | Sysmon Event 1 / 13 | `100102` (custom) | 10 | ⚠️ Rule written — not firing (telemetry gap, see note) |
| 10 | **T1548.002** UAC Bypass | Privilege Escalation | `T1548.002-1` | **Windows Defender** (AV block) | Defender detection | — | ✅ Blocked by AV |

> **5 custom detection rules confirmed firing across 5 ATT&CK tactics**
> (Discovery, Discovery-by-correlation, Persistence, Defense Evasion, Credential
> Access), plus the built-in detection for account creation (T1136.001). The
> custom rules live in [`rules/local_rules.xml`](../rules/local_rules.xml) — the
> detection-engineering core of this project: turning raw Sysmon telemetry into
> named, ATT&CK-mapped alerts.

---

## The real fix: Sysmon → SIEM telemetry gap

The first time the custom rules were deployed, **none of the Sysmon-based rules
fired** — only the Windows Security-log rule (T1136.001) worked.

Root cause: the Wazuh agent was not collecting the Sysmon channel at all. Sysmon
was logging locally (confirmed with `Get-WinEvent -LogName
"Microsoft-Windows-Sysmon/Operational"`), but the agent's `ossec.conf` had no
`localfile` block for that channel. Adding it:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

…and restarting the agent made **five detections light up at once**. The lesson:
a detection rule is only as good as the telemetry feeding it — always verify the
data source reaches the SIEM before blaming the rule.

---

## Walk-through: T1136.001 — Create Account (confirmed)

**Attack**
```powershell
Invoke-AtomicTest T1136.001 -TestNumbers 4
# creates local user "T1136.001_CMD" via: net user /add
```

Searching `T1136.001_CMD` in Threat Hunting returned 3 alerts (rules `60109`
×2 "User account enabled or created", `60110` "User account changed", level 8),
mapped automatically to **Persistence** on the agent's MITRE ATT&CK view.

**Analyst takeaway** — account creation (event 4720) is a high-value persistence
signal. In a real SOC this should trigger: confirm the account was expected, who
created it, from which session, and whether it was added to a privileged group
(event 4732).

---

## Walk-through: T1003.002 — Dump SAM (Credential Access)

**Attack**
```powershell
Invoke-AtomicTest T1003.002 -TestNumbers 1
# reg save of HKLM\SAM, HKLM\SYSTEM, HKLM\SECURITY
```

Exporting the SAM/SYSTEM/SECURITY hives lets an attacker extract local password
hashes offline. Custom rule `100105` matches the `reg save`/`reg export` of those
hives and raises a level-12 Credential Access alert.

![Rule 100105 firing on reg save of the SAM/SYSTEM/SECURITY hives, level 12 Credential Access](../screenshots/t1003-sam-dump.png)

**Analyst takeaway** — legitimate admins almost never `reg save hklm\sam`. This is
a high-fidelity signal: on a real host it warrants immediate investigation of the
process parent, the user, and whether the dumped files were moved off the machine.

---

## Walk-through: T1070.001 — Clear Windows Event Logs (Defense Evasion)

Clearing event logs is a classic anti-forensics move to erase an intruder's tracks.
Rule `100104` matches `wevtutil cl` / `Clear-EventLog` and raises a level-12 alert.
The hardened regex catches it whether it runs directly or wrapped in `cmd /c`:

![Rule 100104 firing twice on wevtutil cl, direct and cmd-wrapped, level 12 Defense Evasion](../screenshots/t1070-log-cleared.png)

**Analyst takeaway** — a log-clear on a server is almost always either an admin
doing maintenance (confirm it) or an attacker cleaning up. Either way it should
never pass silently; pairing it with Windows event 1102 gives a second source.

---

## Walk-through: behavioural correlation — recon burst (100101)

Single discovery commands (whoami, systeminfo, ipconfig…) are low-signal on their
own — admins run them too. Rule `100100` tags each one (level 5), and rule
`100101` correlates **4+ of them from the same host within 2 minutes** into a
single level-10 "Reconnaissance behaviour" alert.

**Analyst takeaway** — this is the difference between logging noise and a
detection: one `whoami` is nothing; a burst of discovery in two minutes is an
attacker (or a script) enumerating the host. Correlation turns volume into signal.

---

## Note: T1548.002 (UAC Bypass) blocked by Windows Defender

Running the UAC-bypass atomic triggered **Windows Defender**, which quarantined it
as malware before it executed — defense in depth: even techniques the custom rules
do not cover were stopped and logged by the endpoint's built-in protection.

---

## Open item: T1547.001 Registry Run Keys (100102) — telemetry gap under investigation

Rule `100102` is written to flag autorun persistence in the
`...\CurrentVersion\Run` key. The technique was executed successfully
(`Invoke-AtomicTest T1547.001-1`, exit 0, run 10× in a loop), and the `reg.exe`
process events **are present on the endpoint**, carrying the Run-key path in the
command line:

```
Image:       C:\Windows\System32\reg.exe
CommandLine: REG  ADD "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v ... /d ...
```

Yet rule `100102` never fired. This was confirmed at the source of truth, not just
the dashboard:

```bash
# archived alerts for the test day:
zgrep -c '100100' .../ossec-alerts-28.json.gz   # -> 31  (sibling rule, same parent SID 61603)
zgrep -c '100102' .../ossec-alerts-28.json.gz   # ->  0
```

**What was ruled out during debugging:**
- Rule logic — field (`win.eventdata.commandLine`) and regex verified; a sibling
  rule (`100100`) using the **same** parent SID `61603` fired 31× in the same window.
- Stale rule file — confirmed the deployed `100102` on the manager matched the repo.
- Dashboard-only indexing lag — checked `alerts.json` directly (0 hits), so the
  alert was never generated, not merely un-indexed.
- Intermittent event loss — ran the technique 10× back-to-back; 0 alerts.

**Current hypothesis:** the `reg.exe` Run-key process events are not reaching the
manager's analysis engine in this environment, while other Sysmon Event 1 process
events (whoami, schtasks, wevtutil, cmd) do. Likely an agent-forwarding /
event-channel handling quirk on a resource-shared host (this box also runs a DNS
service + the Wazuh indexer). **Next step:** enable `logall_json` archiving to
inspect the raw decoded event, and test the rule chain with a true
eventchannel-formatted sample in `wazuh-logtest`.

Documented here rather than hidden — a rule that is written and honestly marked
"not yet firing, here's why" is worth more than a catalog that claims a detection
it cannot reproduce.

---

## How detections were validated

1. Revert the target VM to the `baseline-monitored` snapshot.
2. Run one Atomic test.
3. In Wazuh → Threat Hunting → Events, filter `agent.name: Win11-Target` and
   search for the technique artefact (user name, task name, command).
4. Confirm the firing rule id, level and MITRE mapping — and for the ambiguous
   case, verify against `alerts.json` on the manager, not only the dashboard.
5. Where the built-in ruleset did not raise a named alert, write a custom rule
   (see `rules/local_rules.xml`) and re-test.

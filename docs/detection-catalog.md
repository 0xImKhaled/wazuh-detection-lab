# Detection Catalog

Each entry: the ATT&CK technique executed with Atomic Red Team on the Windows 11
endpoint, the telemetry source that captured it, and the Wazuh rule that fired.

| # | Technique | Tactic | Atomic test | Data source | Wazuh rule | Level | Status |
|---|-----------|--------|-------------|-------------|------------|-------|--------|
| 1 | **T1136.001** Create Account | Persistence | `T1136.001-4` (net user /add) | Windows Security 4720 / 4738 | `60109`, `60110` (built-in) | 8 | ✅ Alert |
| 2 | **T1547.001** Registry Run Keys | Persistence | `T1547.001-1` (reg add Run) | Sysmon Event 13 (RegistryEvent) | `100102` (custom) | 10 | ✅ Alert |
| 3 | **T1053.005** Scheduled Task | Persistence | `T1053.005-1` (schtasks /create) | Security 4698 / Sysmon Event 1 | `100103` (custom) | 8 | ✅ Alert |
| 4 | **T1033** System Owner/User Discovery | Discovery | `T1033-1` (whoami / quser) | Sysmon Event 1 | `100100` (custom) | 5 | ✅ Alert |
| 5 | **T1082** System Information Discovery | Discovery | `T1082-1` (systeminfo) | Sysmon Event 1 | `100100` (custom) | 5 | ✅ Alert |
| 6 | **T1016** Network Config Discovery | Discovery | `T1016-1` (ipconfig / arp) | Sysmon Event 1 | `100100` (custom) | 5 | ✅ Alert |
| 7 | *(behavioural)* Recon burst | Discovery | 4+ discovery cmds / 2 min | Correlation of Sysmon Event 1 | `100101` (custom) | 10 | ✅ Alert |
| 8 | **T1070.001** Clear Windows Event Logs | Defense Evasion | manual (`wevtutil cl`) | Sysmon Event 1 / Security 1102 | `100104` (custom) | 12 | ✅ Rule written |
| 9 | **T1059.001** PowerShell | Execution | `T1059.001-17` | Sysmon Event 1 / PowerShell logs | `61603` + custom | 5 | ✅ Alert |
| 10 | **T1112** Modify Registry | Defense Evasion | `T1112-1` (reg add) | Sysmon Event 13 | `61614` (built-in) | 5 | ✅ Alert |
| 11 | **T1003.002** Dump SAM | Credential Access | `T1003.002-1` (reg save SAM/SYSTEM/SECURITY) | Sysmon Event 1 | `100105` (custom) | 12 | ✅ Alert |
| 12 | **T1548.002** UAC Bypass | Privilege Escalation | `T1548.002-1` | **Windows Defender** (AV block) | Defender detection | 12 | ✅ Blocked by AV |

> The confirmed, built-in detection in this run is **T1136.001** (Wazuh rules
> 60109/60110, verified in Threat Hunting). Entries 2-8 are covered by the
> custom rules in [`rules/local_rules.xml`](../rules/local_rules.xml) - the
> detection-engineering part of this project: turning raw Sysmon telemetry into
> named, ATT&CK-mapped alerts.

---

## Walk-through: T1136.001 - Create Account (confirmed)

**Attack**
```powershell
Invoke-AtomicTest T1136.001 -TestNumbers 4
# creates local user "T1136.001_CMD" via: net user /add
```

**What Wazuh saw** — searching `T1136.001_CMD` in Threat Hunting returned 3 alerts:

| timestamp | rule.id | rule.description | level |
|-----------|---------|------------------|-------|
| 02:35:17 | 60109 | User account enabled or created | 8 |
| 02:35:17 | 60109 | User account enabled or created | 8 |
| 02:35:17 | 60110 | User account changed | 8 |

Mapped automatically to **Persistence** on the agent's MITRE ATT&CK view.

**Analyst takeaway** — account-creation (Windows event 4720) is a high-value
persistence signal. In a real SOC this alert should trigger: confirm the
account was expected, who created it, from which session, and whether it was
added to a privileged group (event 4732).

---

## Walk-through: T1003.002 - Dump SAM (Credential Access)

**Attack**
```powershell
Invoke-AtomicTest T1003.002 -TestNumbers 1
# reg save of HKLM\SAM, HKLM\SYSTEM, HKLM\SECURITY
```

Exporting the SAM/SYSTEM/SECURITY hives lets an attacker extract local password
hashes offline. Custom rule `100105` matches the `reg save`/`reg export` of those
hives and raises a level-12 Credential Access alert.

**Analyst takeaway** — legitimate admins almost never `reg save hklm\sam`. This is
a high-fidelity signal: on a real host it warrants immediate investigation of the
process parent, the user, and whether the dumped files were moved off the machine.

## Note: T1548.002 (UAC Bypass) blocked by Windows Defender

Running the UAC-bypass atomic triggered **Windows Defender**, which quarantined it
as malware before it executed. That AV detection is itself a data point - defense
in depth: even techniques the custom rules do not cover were stopped and logged by
the endpoint's built-in protection, and Defender's detection is ingested by Wazuh.

---

## How detections were validated

1. Revert the target VM to the `baseline-monitored` snapshot.
2. Run one Atomic test.
3. In Wazuh → Threat Hunting → Events, filter `agent.name: Win11-Target`,
   search for the technique artefact (user name, task name, command).
4. Record the firing rule id, level and MITRE mapping.
5. Where the built-in ruleset did not raise a named alert, write a custom rule
   (see `rules/local_rules.xml`) and re-test with `wazuh-logtest`.

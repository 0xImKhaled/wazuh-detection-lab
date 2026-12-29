# Detection Catalog

Each row below is a technique I ran with Atomic Red Team on the Windows 11 box, the
telemetry that caught it, and the Wazuh rule that fired. The Status column is what I
actually verified against `alerts.json` on the manager, not what I assumed would
happen.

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
| 9 | **T1547.001** Registry Run Keys | Persistence | `T1547.001-1` (reg add Run) | Sysmon Event 1 / 13 | `100102` (custom) | 10 | ⚠️ Rule written, not firing (see note) |
| 10 | **T1548.002** UAC Bypass | Privilege Escalation | `T1548.002-1` | **Windows Defender** (AV block) | Defender detection | n/a | ✅ Blocked by AV |

That's 5 custom rules confirmed firing across 5 tactics (Discovery, discovery by
correlation, Persistence, Defense Evasion, Credential Access), plus the built-in
detection for account creation. The custom rules live in
[`rules/local_rules.xml`](../rules/local_rules.xml). That file is the real
detection-engineering part of the project: taking raw Sysmon telemetry and writing
named, ATT&CK-mapped rules on top of it.

## The fix that actually mattered: Sysmon telemetry wasn't reaching the SIEM

First time I deployed the custom rules, nothing fired except the Windows Security
log rule (T1136.001). Every Sysmon-based rule was silent.

The cause was the agent not collecting the Sysmon channel. Sysmon was writing events
locally fine (I checked with `Get-WinEvent -LogName
"Microsoft-Windows-Sysmon/Operational"`), but the agent's `ossec.conf` had no
`localfile` block pointing at that channel. I added this:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Restarted the agent and five detections started firing. What I took from it: check
that the data actually reaches the SIEM before you assume the rule is broken. I
spent a while blaming my regex when the events were just never arriving.

## T1136.001 Create Account

```powershell
Invoke-AtomicTest T1136.001 -TestNumbers 4
# creates local user "T1136.001_CMD" via net user /add
```

Searching `T1136.001_CMD` in Threat Hunting gave 3 alerts: `60109` twice ("User
account enabled or created") and `60110` ("User account changed"), all level 8. The
agent mapped them to Persistence on its own.

Account creation (event 4720) is worth alerting on. In a real SOC I'd want to know
who created it, from which session, whether it was expected, and whether it got
added to a privileged group (event 4732).

## T1003.002 Dump SAM

```powershell
Invoke-AtomicTest T1003.002 -TestNumbers 1
# reg save of HKLM\SAM, HKLM\SYSTEM, HKLM\SECURITY
```

Saving the SAM, SYSTEM and SECURITY hives lets an attacker pull local password
hashes and crack them offline. Rule `100105` matches `reg save` / `reg export` of
those hives and fires a level 12 Credential Access alert.

![Rule 100105 firing on reg save of the SAM/SYSTEM/SECURITY hives, level 12 Credential Access](../screenshots/t1003-sam-dump.png)

Admins basically never run `reg save hklm\sam`, so this one is low noise. On a real
host I'd go straight to the process parent, the user, and whether the saved files
left the machine.

## T1070.001 Clear Windows Event Logs

Wiping event logs is a standard way to cover tracks. Rule `100104` matches
`wevtutil cl` and `Clear-EventLog` at level 12. I hardened the regex so it catches
the command whether it runs on its own or wrapped in `cmd /c`:

![Rule 100104 firing twice on wevtutil cl, direct and cmd-wrapped, level 12 Defense Evasion](../screenshots/t1070-log-cleared.png)

A log clear on a server is either an admin doing maintenance or someone cleaning up
after themselves. It shouldn't go by quietly either way. Windows event 1102 is a
good second source to pair with this.

## Behavioural rule: recon burst (100101)

One discovery command on its own is weak signal. Admins run `whoami` and `ipconfig`
all day. Rule `100100` tags each discovery binary at level 5, and rule `100101`
watches for 4 or more of them from the same host inside 2 minutes and raises one
level 10 "Reconnaissance behaviour" alert.

That gap is the whole point. One `whoami` is nothing. A burst of discovery in two
minutes is a person or a script enumerating the box. The correlation rule is what
turns that volume into something an analyst can actually act on.

## T1548.002 UAC Bypass, stopped by Defender

When I ran the UAC bypass atomic, Windows Defender quarantined it as malware before
it ran. That's its own data point: the endpoint's built-in protection caught a
technique my custom rules don't cover, and Defender's detection gets ingested by
Wazuh too.

## Open item: T1547.001 Registry Run Keys (100102), still not firing

This is the one rule I couldn't get to fire, and I'm leaving it documented instead
of pretending it works.

Rule `100102` is meant to flag autorun persistence written to the
`...\CurrentVersion\Run` key. The technique runs fine (`Invoke-AtomicTest
T1547.001-1`, exit 0, I ran it 10 times in a loop), and the `reg.exe` process events
are there on the endpoint with the Run-key path in the command line:

```
Image:       C:\Windows\System32\reg.exe
CommandLine: REG  ADD "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v ... /d ...
```

But the rule never fired. I checked the manager's own alert log, not just the
dashboard:

```bash
# archived alerts for the test day
zgrep -c '100100' .../ossec-alerts-28.json.gz   # 31  (sibling rule, same parent SID 61603)
zgrep -c '100102' .../ossec-alerts-28.json.gz   # 0
```

What I ruled out while debugging:

- The rule logic. The field (`win.eventdata.commandLine`) and the regex are right,
  and rule `100100`, which hangs off the same parent SID `61603`, fired 31 times in
  the same window.
- A stale rule file. I confirmed the `100102` deployed on the manager matches the
  repo.
- Dashboard indexing lag. The alert isn't in `alerts.json` at all, so it was never
  generated, not just missing from the UI.
- Random event loss. I ran the technique 10 times back to back and got nothing.

Where I've landed: the `reg.exe` Run-key process events aren't reaching the
manager's analysis engine here, even though other Sysmon Event 1 events (whoami,
schtasks, wevtutil, cmd) do. My guess is an agent forwarding or event-channel
handling issue on this box, which is doing a lot at once (it also runs a DNS service
and the Wazuh indexer). Next thing I'll try is turning on `logall_json` to see the
raw decoded event, and feeding a real eventchannel-formatted sample into
`wazuh-logtest`.

I'd rather show this honestly than claim a detection I can't reproduce.

## How I validated detections

1. Roll the target VM back to the `baseline-monitored` snapshot.
2. Run one atomic test.
3. In Wazuh, Threat Hunting > Events, filter `agent.name: Win11-Target` and search
   for the artifact (the user name, task name, or command).
4. Note the rule id, level and MITRE mapping. For the case that wasn't showing up,
   check `alerts.json` on the manager directly instead of trusting the dashboard.
5. If the built-in rules didn't name the alert, write a custom rule in
   `rules/local_rules.xml` and test again.

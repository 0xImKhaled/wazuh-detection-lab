# Wazuh Detection Lab

**A home SOC where I attack a Windows machine and catch myself doing it.**

I built this to practise the blue-team side of my work. The idea is simple: run real
attacker techniques on a Windows 11 box, catch them with a SIEM, and write the rules
that turn raw telemetry into named alerts mapped to MITRE ATT&CK.

- **SIEM:** Wazuh 4.14 (manager, indexer, dashboard) on an always-on Linux box
- **Target:** isolated Windows 11 VM with Sysmon (SwiftOnSecurity config)
- **Attacks:** Atomic Red Team
- **Framework:** every detection mapped to MITRE ATT&CK

![MITRE ATT&CK coverage map for the lab: techniques detected across Persistence, Privilege Escalation, Defense Evasion, Credential Access and Discovery](screenshots/attack-coverage.png)

## What's in here

| | |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | how the lab is wired, with a diagram and the design decisions |
| [`docs/detection-catalog.md`](docs/detection-catalog.md) | every technique I ran, the telemetry that caught it, and the firing rule |
| [`rules/local_rules.xml`](rules/local_rules.xml) | the custom Wazuh rules I wrote |
| [`mitre/navigator-layer.json`](mitre/navigator-layer.json) | ATT&CK Navigator coverage layer |
| [`screenshots/`](screenshots/) | dashboard and alert evidence |

## Coverage so far

5 custom rules confirmed firing across 5 tactics, plus the built-in detection for
account creation. I checked each one against the manager's `alerts.json`, not just
the dashboard:

- **Discovery:** T1033 / T1082 / T1016 (native recon binaries), plus a behavioural
  rule that fires on a burst of discovery commands
- **Persistence:** T1136.001 (create account, built-in), T1053.005 (scheduled task)
- **Defense Evasion:** T1070.001 (clear Windows event logs)
- **Credential Access:** T1003.002 (dump SAM / SYSTEM / SECURITY)

I also ran T1548.002 (UAC bypass, which Windows Defender blocked) and T1547.001
(registry Run key). The Run-key rule is written but isn't firing yet, and I left an
honest note in the catalog about the telemetry gap I'm still chasing.

Here is the whole intrusion, start to finish, and where each step got caught:

![Attack timeline: discovery, persistence, credential access and defense evasion all detected, and a UAC bypass blocked by Windows Defender](screenshots/attack-timeline.png)

And the alerts themselves, firing in Wazuh's Threat Hunting view:

![Custom detection rules firing in Wazuh, each with its rule id, level and MITRE mapping](screenshots/dashboard-overview.png)

Full breakdown, including the debugging, is in the
[detection catalog](docs/detection-catalog.md). The same coverage is in
[`mitre/navigator-layer.json`](mitre/navigator-layer.json) if you want to load it in
the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).

## The detection-engineering part

The built-in Wazuh ruleset already catches obvious things like account creation
(rules 60109/60110, confirmed here). The work I cared about was the gaps. For
techniques that only showed up as raw Sysmon telemetry, I wrote my own rules in
[`rules/local_rules.xml`](rules/local_rules.xml), for example:

- one that names the native discovery binaries (whoami, systeminfo, ipconfig, and so on)
- a behavioural one that fires when several discovery commands run on one host inside two minutes, so a recon burst stands out from a one-off
- one for log clearing (`wevtutil cl` / `Clear-EventLog`)
- one for credential access (`reg save` of the SAM/SYSTEM/SECURITY hives)

The thing that actually taught me the most was a bug. On first deploy none of the
Sysmon rules fired. Sysmon was logging locally, but the agent wasn't collecting the
channel at all: its `ossec.conf` was missing the
`Microsoft-Windows-Sysmon/Operational` `localfile` block. Once I added it, five
detections started firing. Since then I check that the data reaches the SIEM before
I touch the rule. That's also why I left T1547.001 marked as written-but-not-firing
in the catalog instead of quietly claiming it. I confirmed in `alerts.json` that it
never fired and wrote up why.

## What this shows

- Standing up and tuning a SIEM end to end, from ingest to decoding to correlation to the dashboard
- Working with Windows telemetry through Sysmon, and reading process lineage and command lines
- Writing and testing SIEM rules mapped to MITRE ATT&CK
- Emulating an adversary with Atomic Red Team and validating detections against it

## Reproduce it

1. Install Wazuh (all-in-one) on the SIEM host.
2. On the target VM, install the Wazuh agent and Sysmon, then point the agent at the manager.
3. Copy `rules/local_rules.xml` to `/var/ossec/etc/rules/` and restart the manager.
4. Run an atomic, for example `Invoke-AtomicTest T1136.001 -TestNumbers 4`.
5. Watch the alert land in Threat Hunting. More detail in [`docs/`](docs/).

## Contact

Khaled Alqahtani · [github.com/0xImKhaled](https://github.com/0xImKhaled) · khaledoffalqahtani@gmail.com

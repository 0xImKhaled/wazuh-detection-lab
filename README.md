# Wazuh Detection Lab

**A home SOC where I attack a Windows machine and catch myself doing it.**

I built a small security-operations lab to practise the blue-team side of my
work: run real attacker techniques on a Windows 11 endpoint, then detect them
with a SIEM and write the rules that turn raw telemetry into named,
ATT&CK-mapped alerts.

- **SIEM:** Wazuh 4.14 (manager + indexer + dashboard) on an always-on Linux box
- **Target:** isolated Windows 11 VM with Sysmon (SwiftOnSecurity config)
- **Attacks:** Atomic Red Team
- **Framework:** every detection mapped to MITRE ATT&CK

![Custom detection rules firing in Wazuh: native discovery, a recon-burst correlation alert, and scheduled-task persistence, each mapped to MITRE ATT&CK](screenshots/dashboard-overview.png)

## What's in here

| | |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | how the lab is wired, with a diagram and the design decisions |
| [`docs/detection-catalog.md`](docs/detection-catalog.md) | every technique run, the telemetry that caught it, and the firing rule |
| [`rules/local_rules.xml`](rules/local_rules.xml) | the custom Wazuh rules I wrote |
| [`mitre/navigator-layer.json`](mitre/navigator-layer.json) | ATT&CK Navigator coverage layer |
| [`screenshots/`](screenshots/) | dashboard + alert evidence |

## Coverage so far

**5 custom detection rules confirmed firing across 5 ATT&CK tactics**, plus the
built-in detection for account creation — each verified against the manager's
`alerts.json`, not just the dashboard:

- **Discovery** — T1033 / T1082 / T1016 (native recon binaries) **+ a behavioural
  correlation rule** that fires on a burst of discovery commands
- **Persistence** — T1136.001 (create account, built-in) · T1053.005 (scheduled task)
- **Defense Evasion** — T1070.001 (clear Windows event logs)
- **Credential Access** — T1003.002 (dump SAM / SYSTEM / SECURITY)

Also exercised: **T1548.002** (UAC bypass — blocked by Windows Defender) and
**T1547.001** (registry Run key — rule written, with an honest note on a telemetry
gap I'm still investigating).

Full breakdown — including the debugging write-up — in the
[detection catalog](docs/detection-catalog.md).

Drop [`mitre/navigator-layer.json`](mitre/navigator-layer.json) into the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) to see the
heat map.

## The detection-engineering part

The built-in Wazuh ruleset already catches high-signal events like account
creation (rules 60109/60110, confirmed in this lab). The interesting work is the
gaps. For techniques that only showed up as raw Sysmon telemetry, I wrote custom
rules in [`rules/local_rules.xml`](rules/local_rules.xml) — for example:

- a rule that names the native **discovery** binaries (whoami, systeminfo, ipconfig…),
- a **behavioural** rule that fires when several discovery commands run on one host inside two minutes (recon, not a one-off),
- a **log-clearing** rule for `wevtutil cl` / `Clear-EventLog`,
- a **credential-access** rule for `reg save` of the SAM/SYSTEM/SECURITY hives.

**The fix that made it all work:** on first deploy, none of the Sysmon-based rules
fired. Sysmon was logging locally but the agent wasn't collecting the channel —
its `ossec.conf` was missing the `Microsoft-Windows-Sysmon/Operational`
`localfile` block. Adding it lit up five detections at once. A rule is only as good
as the telemetry feeding it — so I now verify the data source reaches the SIEM
before touching the rule. That same instinct is why one rule
([T1547.001](docs/detection-catalog.md#open-item-t1547001-registry-run-keys-100102--telemetry-gap-under-investigation))
is documented as "written but not firing" rather than quietly claimed: I confirmed
against `alerts.json` that it never fired and wrote up why.

## What this shows

- Standing up and tuning a SIEM end to end (ingest → decode → correlate → visualise)
- Windows telemetry with Sysmon, and reading process lineage / command lines
- Writing and testing SIEM detection rules, mapped to MITRE ATT&CK
- Adversary emulation with Atomic Red Team, and validating detections against it

## Reproduce it

1. Install Wazuh (all-in-one) on the SIEM host.
2. On the target VM: install the Wazuh agent + Sysmon, point the agent at the manager.
3. Copy `rules/local_rules.xml` to `/var/ossec/etc/rules/` and restart the manager.
4. Run an atomic, e.g. `Invoke-AtomicTest T1136.001 -TestNumbers 4`.
5. Watch the alert land in Threat Hunting. Details in [`docs/`](docs/).

## Contact

Khaled Alqahtani — [github.com/0xImKhaled](https://github.com/0xImKhaled) · khaledoffalqahtani@gmail.com

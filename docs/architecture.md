# Lab Architecture

A self-contained SOC detection lab built on spare hardware: one always-on Linux
box runs the SIEM, one isolated Windows VM is the monitored target that gets
attacked.

![Detection pipeline: Atomic Red Team on the endpoint, Sysmon telemetry, the Wazuh agent shipping events, the manager decoding and evaluating rules, and an ATT&CK-mapped alert](../screenshots/pipeline.png)

The same flow in detail:

```mermaid
flowchart LR
    subgraph ATT["Attacker (same console)"]
        ART["Atomic Red Team<br/>runs ATT&CK techniques"]
    end

    subgraph VM["Windows 11 VM (target, NAT, isolated)"]
        direction TB
        SYS["Sysmon<br/>(SwiftOnSecurity config)"]
        WIN["Windows Security / System logs"]
        AGENT["Wazuh agent"]
        ART --> SYS
        ART --> WIN
        SYS --> AGENT
        WIN --> AGENT
    end

    subgraph SRV["Linux host, Wazuh 4.14 manager"]
        direction TB
        MGR["Wazuh manager<br/>decoders + rules"]
        IDX["Indexer (OpenSearch)"]
        DASH["Dashboard"]
        MGR --> IDX --> DASH
    end

    AGENT -- "encrypted 1514/tcp" --> MGR
    RULES["custom rules<br/>local_rules.xml"] -.-> MGR
    MGR -->|"ATT&CK-mapped alerts"| DASH
```

## Components

| Component | Host | Role |
|-----------|------|------|
| Wazuh manager + indexer + dashboard | Linux laptop (always on) | SIEM: ingest, decode, correlate, visualise |
| Wazuh agent | Windows 11 VM | ships Sysmon + Windows event logs |
| Sysmon (SwiftOnSecurity config) | Windows 11 VM | rich process / registry / network telemetry |
| Atomic Red Team | Windows 11 VM | detonates ATT&CK techniques |

## Design decisions

- The target is a throwaway VM on NAT. It can reach the manager to ship logs but
  stays isolated from the rest of the network. I restore a clean
  `baseline-monitored` snapshot between tests so every run starts from the same
  state.
- I went with Sysmon instead of relying on bare Windows logging. The native logs
  miss most process and registry activity, and the SwiftOnSecurity config gives the
  process lineage and command lines the detections actually need.
- The manager runs on a low-spec box, so I disabled the Wazuh
  vulnerability-detection module to keep CPU free for log ingestion. That box also
  runs a DNS service, so it is already doing enough.

## Data flow

1. Atomic Red Team runs a technique on the Windows VM.
2. Sysmon and the Windows event channels record the activity.
3. The Wazuh agent ships those events to the manager over an encrypted channel.
4. Manager decoders normalise the events; built-in and custom rules evaluate
   them and attach the ATT&CK technique id.
5. Alerts surface in the dashboard (Threat Hunting + MITRE ATT&CK views).

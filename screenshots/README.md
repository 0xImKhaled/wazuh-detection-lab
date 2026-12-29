# Screenshots

Evidence from the lab, all taken in the Wazuh dashboard.

- `dashboard-overview.png` : Threat Hunting events for the target, showing several
  custom rules firing at once (discovery, the recon-burst correlation alert, and
  scheduled-task persistence) with their levels and ATT&CK mapping.
- `t1003-sam-dump.png` : rule 100105 firing on `reg save` of the SAM/SYSTEM/SECURITY
  hives, level 12 Credential Access.
- `t1070-log-cleared.png` : rule 100104 firing on `wevtutil cl`, caught both as a
  direct call and wrapped in `cmd /c`, level 12 Defense Evasion.

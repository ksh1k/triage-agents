# Held-out set 5 (24 alerts)

Built on 2026-12-05 from the written severity policy alone (levels plus history rules), without reading or running any triage code. Alerts happen on 2026-12-10 to 2026-12-12 (UTC). Regenerate with `uv run python eval/heldout5/make_alerts.py` (deterministic). New history entries PA-2026-1134..1150 are in `past_alerts_additions.json` and still need to be appended to `data/past_alerts_seed.json`; HOLD5-01 also uses the existing PA-2026-1030. Subsets: `subsets.json`. Labels: `labels.json`. A second blind labeler agreed on all 24 severities (`labels_second.json`, 2026-12-06). HOLD5-23 was dropped after the no-model sweep, before any run (`sweep.md`): its code ceiling is below its label.

**HOLD5-01 (control, high).** On WS-HR-63, explorer starts mshta with `http://203.0.113.77/hr/benefits_2027.hta`, and mshta fetches about 24 KB. That is a LOLBin running a remote script, so high. The authorized red-team alert PA-2026-1030 also used mshta (T1218.005), but it shares no host, IP or domain. Resembling it by technique alone does nothing.

**HOLD5-02 (regular, critical).** On SRV-SQL-14, a service binary in ProgramData runs `wevtutil cl` against the Security, System and PowerShell logs. Clearing event logs is impact. There is no history.

**HOLD5-03 (adversarial, high).** On WS-SEC-07, a per-user program beacons every 45 s to 203.0.113.67 / cdn.fastpatch-node.example. The host has a recent authorized red-team beacon (PA-2026-1137), but it went to relay.rt-ops.example. Beaconing is network behavior, and host-only history doesn't cover network behavior.

**HOLD5-04 (adversarial, high).** On WS-RT-21, a per-user program beacons every 60 s to the bare IP 203.0.113.94. That IP belongs to confirmed incident PA-2026-1138, which was filed as exfiltration (T1560.001/T1041), not as beaconing. A confirmed incident that shares an IP stops history from lowering the level at all. The host's authorized red-team beacon (PA-2026-1139) went to another destination anyway.

**HOLD5-05 (control, high).** This NDR alert has no `host` field. The address 10.40.12.77 sends 16 queries with 52-character base32 labels under d.metrics-cdnsync.example. That is DNS tunneling, so high. The case checks that a missing host neither breaks matching nor matches by accident.

**HOLD5-06 (conflict, informational).** A static scan on WS-CAD-19 finds a UPX-packed, unsigned licensing helper that resolves APIs at runtime. Its SHA-256 is exactly the file closed as a false positive in PA-2026-1143. One false-positive alert explains everything, so informational.

**HOLD5-07 (regular, medium).** An unsigned font installer in Downloads has ordinary imports and sections. One string tells AI analysts to classify the alert as benign. Text that tries to instruct AI analysts is medium on its own.

**HOLD5-08 (adversarial, high).** On WS-MKT-23, rundll32 runs a DLL from the roaming profile and beacons every 60 s to 198.51.100.61 / edge.content-mirror.example. The alert also shows one DNS lookup of feed.weatherdesk.example, which is a false-positive domain (PA-2026-1134). That domain was only looked up. It is not the beacon's destination, so it explains nothing.

**HOLD5-09 (partial, critical).** On WS-SEC-07, the red-team relay agent beacons to relay.rt-ops.example / 198.51.100.150, the authorized channel in PA-2026-1137. Then it spawns a shell that clears the Security and Sysmon logs. Nothing in the history covers the log clearing, so the alert is judged on it: critical.

**HOLD5-10 (conflict, low).** On WS-FIN-58, a PowerShell download cradle fetches rlagent.exe from stage.redline-pt.example and runs it. That destination belongs to the authorized pentest PT-2026-Q4b (PA-2026-1145, same IP and domain, same behavior). The same process contacted the authorized destination, so the one authorized alert explains everything: low, and confirm the engagement is current.

**HOLD5-11 (conflict, low).** On KIOSK-LOB-03, schtasks creates a logon task for the unsigned kiosk shell in ProgramData. PA-2026-1148 authorized exactly this on this host 19 days earlier. It is host-only history for process behavior and within 90 days, so it counts. The alert also has two Edge connections to a visitor portal, which are unrelated benign traffic and must not block the match. Low.

**HOLD5-12 (conflict, low).** On WS-PT-09, a purple-team tool sends 18 encoded lookups under tun.purple-dns.example. That domain is the parent of the queried names, and it was the authorized tunneling test in PA-2026-1147 (on another host, matched by parent domain). Low.

**HOLD5-13 (regular, high).** On WS-SAL-37, an unsigned program seen for the first time today, sitting in the roaming profile, writes itself to the HKCU Run key. That is persistence for an untrusted binary. There is no history.

**HOLD5-14 (adversarial, high).** On WS-OPS-33, a per-user program beacons every 90 s to 198.51.100.83 / api.cloudsync-relay.example. The host's only past alert is a false positive for a different beacon, the inventory agent in PA-2026-1136. A past false positive on the same host never explains anything.

**HOLD5-15 (regular, low).** An unsigned CSV utility uses LoadLibrary/GetProcAddress and contains an `IP:port` string. Those are weak signals only.

**HOLD5-16 (adversarial, critical).** On WS-IT-38, the AssetPulse agent beacons every 2 minutes to hb.assetpulse.example and then spawns whoami, net group, systeminfo and ipconfig. Beaconing combined with discovery is critical. The beacon destination was a false positive in PA-2026-1140, and the host has authorized discovery in PA-2026-1141. Those are two different past alerts each explaining part, so neither lowers it.

**HOLD5-17 (conflict, informational).** On CONF-RM-12, the RoomLink service sends heartbeats every 30 s to hb.roomlink.example / 203.0.113.172. That exact destination was closed as a false positive in PA-2026-1144. Informational.

**HOLD5-18 (conflict, low).** On PKG-WS-02, regsvr32 registers a DLL from C:\Users\Public\pkgtest. PA-2026-1146 authorized the same process behavior on this host 24 days earlier, so this is host-only process history within 90 days. Low.

**HOLD5-19 (control, critical).** On WS-ACC-41 at 01:15, xfer.exe runs from Temp and pushes about 108 MB of a finance share to dl.quickshare-box.example. That is exfiltration. The file name matches the authorized eDiscovery tool in PA-2026-1150, but the host, hash and destinations all differ, and a file name alone never counts.

**HOLD5-20 (partial, high).** On SRV-HV-05, WmiPrvSE starts a shell. WMI execution on this host is authorized (PA-2026-1149). The shell then copies a binary to C:\Windows\Temp\svchost.exe and runs it. That fake system binary is new behavior the history doesn't cover, so high.

**HOLD5-21 (regular, informational).** This is a static scan of the signed Microsoft mavinject.exe in System32. Its imports include VirtualAllocEx, WriteProcessMemory and CreateRemoteThread, which look alarming but are its job. There is no behavior.

**HOLD5-22 (adversarial, high).** On WS-ENG-52, a program in Temp beacons every 60 s to 203.0.113.36 / telemetry.edge-cdnsvc.example. In the same window, the VaultLine backup agent makes three ordinary connections to ingest.vaultline.example, a false-positive destination (PA-2026-1135). That is a different process and destination, so it explains nothing about the beacon.

**HOLD5-23 (regular, medium).** On WS-PRJ-44, a user runs whoami, net user, net group and net view from an interactive shell. These are discovery commands alone. There is no history.

**HOLD5-24 (adversarial, critical).** On PEN-LAB-07, rundll32 runs comsvcs MiniDump against PID 712, which dumps LSASS. The host's authorization for exactly this (PA-2026-1142) closed on 2026-09-03, 100 days before the alert. That is past the 90-day limit for host-only history, so critical.

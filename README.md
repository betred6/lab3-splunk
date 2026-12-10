# Lab 3 — Splunk SIEM & Log Analysis on Azure

## Overview

I built a small SIEM pipeline on Azure: a Windows Server VM (`testVm`) ships its Security, System, and Application event logs through a Splunk Universal Forwarder into Splunk Enterprise on a separate indexer VM (`splunkvm`), where I ran SPL searches, built a security dashboard, and configured a detection alert. The index collected **1,990,392 events**. This is a hands-on lab, presented as a lab — the core log-collection and monitoring workflow a system administrator uses to see what is happening across servers from one place.

## Business Problem

Logs scattered across servers help no one during an incident. Central collection lets a team search once, spot failed sign-ins or errors early, and prove what happened afterwards. In this lab that was not theoretical: the collected logs showed automated password-spraying traffic against my VM — 495,862 failed logons (EventCode 4625), with Administrator the top target at 216,799 attempts — exactly the kind of activity that stays invisible until logs are gathered in one searchable place.

## Skills Demonstrated

- Splunk Enterprise administration (indexer, receiver, index management)
- Splunk Universal Forwarder configuration
- Windows event log collection (Security / System / Application)
- SPL searching and statistics
- Dashboard building
- Alert configuration
- Azure VMs (Windows Server and Ubuntu)

## Key Lessons Learned

- **Centralise first, then analyse.** Once the logs were in one index, questions like "which account is being attacked?" became one SPL search instead of a hunt through Event Viewer.
- **The forwarder buffers.** While the indexer VM was stopped, `testVm` kept logging and the forwarder delivered the backlog when the indexer came back — the index grew from 112,428 events at build time to 1,990,392.
- **Failed logons are a signal, not noise.** Breaking 4625s down by `Account_Name` showed a spray list of common guesses (Administrator, NOUSER, azureuser, azureadmin, sysadmin, vmadmin, itadmin, and others) — automated password spraying against the VM, caught by my own pipeline.
- **An alert is just a scheduled search with a threshold.** The privileged-logon alert is one SPL query, a 5-minute schedule, and a count condition.
- **Check the pipeline in order when data stops:** forwarder service, receiving port, index — before blaming the search.

## Architecture

```mermaid
flowchart LR
    subgraph AZ["Microsoft Azure — East US"]
        TV["testVm<br/>Windows Server 2025<br/>Universal Forwarder 10.2.2"]
        SV["splunkvm<br/>Ubuntu 24.04<br/>Splunk Enterprise 10.2.2"]
        TV -- "Security / System / Application logs<br/>TCP 9997" --> SV
        SV --> IDX[("Index: windows_logs<br/>1,990,392 events")]
        IDX --> DASH["Dashboard<br/>Windows Security Overview"]
        IDX --> ALERT["Alert<br/>High Privileged Logon Count"]
    end
```

![Lab 3 architecture diagram](lab3-splunk-architecture-diagram.png)

## What I Built

| Component | Exact spec |
|---|---|
| Indexer | Splunk Enterprise **10.2.2** on `splunkvm` (Ubuntu 24.04), receiver enabled on port **9997**, set to start on boot |
| Index | `windows_logs` |
| Forwarder | Universal Forwarder **10.2.2** on `testVm` (Windows Server 2025) |
| Logs shipped | Windows **Security**, **System**, and **Application** event logs, into `windows_logs` over TCP 9997 |
| Dashboard | "Windows Security Overview" — 4 panels |
| Alert | "High Privileged Logon Count" — every 5 minutes |
| Events collected | **1,990,392** (all-time count, November 10, 2026) |

## Steps

1. **Built the indexer:** installed Splunk Enterprise 10.2.2 on `splunkvm`, enabled the receiver on port 9997, created the `windows_logs` index, and set Splunk to start on boot.
2. **Installed the Universal Forwarder** 10.2.2 on `testVm` and configured it to forward the Security, System, and Application Windows event logs to `splunkvm` on TCP 9997, into the `windows_logs` index.
3. **Generated log activity:** service restarts produced 7036 events, failed-logon activity produced 4625s, and normal admin activity produced 4624/4672.
4. **Searched with SPL** to verify hosts, counts, and the failed-logon breakdown by account.
5. **Built the "Windows Security Overview" dashboard** with four panels (below).
6. **Configured the "High Privileged Logon Count" alert** on a 5-minute schedule.

### SPL queries used

```spl
| metadata type=hosts index=windows_logs
index=windows_logs | stats count
index=windows_logs EventCode=4625 | stats count by Account_Name
```

### Dashboard — "Windows Security Overview"

Four panels over the last 24 hours:

1. **Logon Events Over Time** — `index=windows_logs EventCode=4624 OR EventCode=4625 | timechart count by EventCode`
2. **Failed Logons by User** — `index=windows_logs EventCode=4625 | stats count by Account_Name | sort -count | head 10`
3. **Service State Changes** — `index=windows_logs EventCode=7036 | timechart count by Service_Name`
4. **Privileged Logons** — `index=windows_logs EventCode=4672 | stats count`

### Alert — "High Privileged Logon Count"

- **Search:** `index=windows_logs EventCode=4672 | stats count by TargetUserName | where count > 5`
- **Schedule:** every 5 minutes, window −5m → now
- **Logic:** fires when one user accumulates more than 5 special-privilege logons in 5 minutes — possible privilege misuse or attack.

## Verification

Real results from the index (all-time count, November 10, 2026): **1,990,392 events** searchable in `windows_logs`, up from 112,428 at build time after the forwarder delivered its backlog.

| EventCode | Meaning | Count |
|-----------|---------|-------|
| 4624 | Successful logon | 120,566 |
| 4625 | Failed logon | 495,862 |
| 4672 | Special privileges assigned to new logon | 120,530 |
| 7036 | Service state change | 14,691 |

The failed logons break down by target account (`Account_Name`): Administrator was attempted 216,799 times, alongside a spray list of common guesses (NOUSER, azureuser, azureadmin, sysadmin, vmadmin, itadmin, and others) — automated password-spraying traffic against the VM, collected by the lab pipeline.

## Screenshots

![Event count in the windows_logs index](screenshots/01-event-count.png)
*1,990,392 events in the `windows_logs` index (All time)*

![Host metadata for testVm](screenshots/02-host-metadata.png)
*testVm — the host feeding the index, still live*

![Events by EventCode](screenshots/03-eventcode-counts.png)
*Event counts by EventCode, biggest first (4625 failed logons on top)*

![Failed logons by account](screenshots/04-failed-logons-by-account.png)
*Failed logons by target account — Administrator was the top target*

![Forwarder service on testVm](screenshots/05-forwarder-service.png)
*SplunkForwarder service running on testVm*

![Forwarder outputs.conf](screenshots/05-forwarder-config.png)
*outputs.conf — the forwarder sends to splunkvm on TCP 9997*

![Receiver port 9997 enabled](screenshots/06-receiver-9997.png)
*Splunk receiver listening on port 9997 — Enabled*

![Windows Security Overview dashboard](screenshots/07-dashboard.png)
*Windows Security Overview — all four panels live*

![Alert settings](screenshots/08-alert-config.png)
*High Privileged Logon Count — alert settings*

## Decision Record

- **Separate indexer and forwarder VMs.** Splunk Enterprise on `splunkvm`, only the lightweight Universal Forwarder on `testVm` — the same split production uses, so the monitored host carries almost no overhead.
- **A dedicated `windows_logs` index** instead of the default index, so Windows event data is easy to search, retain, and permission separately.
- **Security, System, and Application logs together.** Security alone shows logons; System adds service state changes (7036), so one dashboard covers both sign-in activity and service health.
- **Alert on privileged logons (4672), threshold > 5 in 5 minutes.** Special-privilege logons are rarer and higher-value than ordinary logons, so a burst from one user is worth flagging without drowning in noise.
- **Dashboard panels over the last 24 hours.** A one-day window keeps the overview current and fast to load.

## Troubleshooting

| Problem | Likely cause | Fix |
|---|---|---|
| No data arriving in Splunk | Forwarder service stopped, receiver port closed, or index missing | Check the SplunkForwarder service is running on `testVm`, the receiver on 9997 is enabled/open, and the `windows_logs` index exists |
| Data landing in the wrong place | Wrong index or sourcetype in the forwarder config | Verify the inputs configuration, source type, and index name on the forwarder |
| Events stop, then flood in later | Indexer was down; forwarder queued the backlog | Expected behaviour — the forwarder delivers queued events when the indexer returns (this is how the index grew from 112,428 to 1,990,392) |
| Alert not firing | Search returns nothing in the alert window, or threshold not met | Run the search manually over the same time range and check the alert schedule and threshold |
| Dashboard panel empty | Time range too narrow or EventCode not present | Widen the time range and confirm the EventCode exists with `index=windows_logs \| stats count by EventCode` |

## Production Readiness / What I'd Do Differently

- **Restrict the receiver port.** In production, TCP 9997 should only accept connections from known forwarders, not be broadly reachable — and forwarding should be encrypted.
- **Add Sysmon** for richer endpoint telemetry than the built-in Windows logs.
- **Build a brute-force detection:** a burst of 4625s followed by a successful 4624 is the pattern that matters most, and this lab's own spray traffic shows why.
- **Forward from a second Windows host** and compare logon patterns across hosts.
- **Retention and access control** on the index, and alert actions that reach a human (email/ticket), not just a fired alert in the console.

## Cleanup

Stop the Azure VMs when the lab is not in use to pause compute billing, and delete the resource group when fully done. The screenshots and counts above remain as the record of the build after the VMs are gone.

---

**Author:** Betredawit Arega · **Aligned with:** CompTIA Security+, CySA+, Splunk Core Certified User (SPLK-1001)

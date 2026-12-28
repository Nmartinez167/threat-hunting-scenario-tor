<div align="center">

# 🕵️ Threat Hunt: Unauthorized Tor Browser Usage

**Hunting for Tor Browser on a Windows 11 VM with Microsoft Defender for Endpoint, forensic evidence and KQL.**

<img src="https://img.shields.io/badge/Defender_for_Endpoint-0078D4?style=for-the-badge&logo=microsoft&logoColor=white" alt="Microsoft Defender for Endpoint" />
<img src="https://img.shields.io/badge/KQL-3D3D3D?style=for-the-badge&logo=kusto&logoColor=white" alt="KQL" />
<img src="https://img.shields.io/badge/Microsoft_Azure-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white" alt="Microsoft Azure" />
<img src="https://img.shields.io/badge/Tor_Browser-7D4698?style=for-the-badge&logo=torproject&logoColor=white" alt="Tor Browser" />

</div>

> **🚧 Status: in progress.** The forensic evidence confirms Tor Browser was installed and opened. The next step is running the KQL queries below to check for connections to the Tor network.

---

## 📖 Scenario

In this lab scenario, management suspects that employees are using Tor Browser to get around network security controls. There are two warning signs:

- 🌐 Network logs show **unusual encrypted traffic** and **connections to known Tor entry nodes**
- 💬 Anonymous reports say employees have been **discussing ways to reach blocked sites** during work hours

**Goal:** find any Tor usage, work out what happened and report the findings.

---

## 📌 Findings So Far

| Question | Answer | Evidence |
| :-- | :-: | :-- |
| Was Tor Browser installed? | ✅ Yes | Prefetch |
| Was it opened? | ✅ Yes | Prefetch and registry |
| Was it running at collection? | ❌ No | Process list |
| Did it connect to the Tor network? | ⏳ Not confirmed | Needs `DeviceNetworkEvents` |

---

## 🧰 Tools

- **Windows 11 VM** in Microsoft Azure, onboarded to Defender for Endpoint in [an earlier lab](https://github.com/Nmartinez167/defender-vm-isolation)
- **Defender investigation package** for forensic evidence from the VM
- **Kusto Query Language (KQL)** for searching Defender's logs

---

## 🔎 Part 1: Forensic Evidence

I used **Collect Investigation Package** in Defender on `nelson-mde-test` and looked for traces of Tor.

### Prefetch: What Ran and When

Windows creates a prefetch file when a program runs, which helps it start faster next time. That also makes it useful evidence, because it records run times and the files a program loaded.

| Prefetch file | What it showed |
| :-- | :-- |
| `TOR-BROWSER-WINDOWS-X86_64-PO-C7FC6E7B.pf` | The installer ran **once**, from the Downloads folder |
| `FIREFOX.EXE-35FCF642.pf` | `firefox.exe` ran from `Desktop\Tor Browser\Browser` |

**Why `firefox.exe` matters:** Tor Browser is built on Firefox and uses the same file name. The name alone could look harmless, but the `Tor Browser` folder gives it away.

### Registry: Confirming It

The Background Activity Moderator (BAM) part of the registry also records programs that have run. It listed both files:

```text
...\Downloads\tor-browser-windows-x86_64-portable-16.0.4.exe
...\Desktop\Tor Browser\Browser\firefox.exe
```

Two separate sources agree, which makes the finding stronger.

### Timeline

| Time (UTC) | Event | Source |
| :-: | :-- | :-- |
| Dec 27, 2026, 17:04:35 | 📦 Tor Browser 16.0.4 installer run | Prefetch |
| Dec 27, 2026, 17:05:06 | 🚀 Tor Browser first opened, 31 seconds later | Prefetch |
| Dec 27, 2026, 17:40:07 | 🕐 Last recorded Tor Browser activity | BAM |
| Dec 28, 2026, 15:54 | 🔎 Investigation package collected; Tor Browser not running | Process list |

### What This Doesn't Prove

- **Network use.** The package shows connections only at the moment it was collected, and Tor wasn't running then.
- **Which sites were visited.** Nothing in the evidence shows this.
- **How it was installed.** The evidence shows the installer ran, but not which options were used.

---

## 📊 Part 2: KQL Hunt (Next Step)

Defender's logs can answer what the package couldn't. These are the queries I'll use, limited to the time around the known activity.

### 1. Files: `DeviceFileEvents`

**Looking for:** the download, the Tor files and anything the user created afterward.

```kql
DeviceFileEvents
| where DeviceName == "nelson-mde-test"
| where Timestamp between (datetime(2026-12-27 16:30:00) .. datetime(2026-12-27 18:00:00))
| where FileName contains "tor" or FolderPath contains "Tor Browser"
| project Timestamp, ActionType, FileName, FolderPath, SHA256
| order by Timestamp asc
```

### 2. Processes: `DeviceProcessEvents`

**Looking for:** the installer's command line, and whether `tor.exe` started.

```kql
DeviceProcessEvents
| where DeviceName == "nelson-mde-test"
| where Timestamp between (datetime(2026-12-27 16:30:00) .. datetime(2026-12-27 18:00:00))
| where FileName startswith "tor-browser" or FileName =~ "tor.exe" or FolderPath contains "Tor Browser"
| project Timestamp, FileName, FolderPath, ProcessCommandLine, SHA256
| order by Timestamp asc
```

### 3. Network: `DeviceNetworkEvents`

**Looking for:** successful connections made by Tor Browser. This is the query that would confirm Tor was actually used.

```kql
DeviceNetworkEvents
| where DeviceName == "nelson-mde-test"
| where Timestamp between (datetime(2026-12-27 16:30:00) .. datetime(2026-12-27 18:00:00))
| where InitiatingProcessFileName =~ "tor.exe" or InitiatingProcessFolderPath contains "Tor Browser"
| project Timestamp, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName
| order by Timestamp asc
```

---

## 🚨 Recommended Response

If this were a real workplace computer, I would:

1. **Finish the network check** to find out whether Tor was used or only opened.
2. **Report the findings** to the user's manager and the security team, separating what is proven from what isn't.
3. **Isolate the device** if there were signs of data leaving or malware. I tested this in my [VM isolation lab](https://github.com/Nmartinez167/defender-vm-isolation).
4. **Remove Tor Browser and block it** with application control, so it can't be run again.

---

## 🎯 Skills Demonstrated

- Finding evidence of program use in Windows Prefetch and the registry
- Confirming a finding with more than one source
- Building a timeline from forensic evidence
- Writing KQL queries for file, process and network activity
- Separating what the evidence proves from what it doesn't

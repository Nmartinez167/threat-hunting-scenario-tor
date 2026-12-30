<div align="center">

# 🕵️ Threat Hunt: Unauthorized Tor Browser Usage

**Hunting for Tor Browser on a Windows 11 VM with Microsoft Defender for Endpoint, forensic evidence and KQL.**

<img src="https://img.shields.io/badge/Defender_for_Endpoint-0078D4?style=for-the-badge&logo=microsoft&logoColor=white" alt="Microsoft Defender for Endpoint" />
<img src="https://img.shields.io/badge/KQL-3D3D3D?style=for-the-badge&logo=kusto&logoColor=white" alt="KQL" />
<img src="https://img.shields.io/badge/Microsoft_Azure-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white" alt="Microsoft Azure" />
<img src="https://img.shields.io/badge/Tor_Browser-7D4698?style=for-the-badge&logo=torproject&logoColor=white" alt="Tor Browser" />

</div>

> **🚧 Status: in progress.** Tor Browser was installed, opened and **connected to the Tor network**. The file and process queries below are still to be run to fill in the details.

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
| Did it connect to the Tor network? | ✅ Yes | `DeviceNetworkEvents` |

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

### What This Doesn't Prove

- **Network use.** The package shows connections only at the moment it was collected, and Tor wasn't running then. I checked this separately in [Part 2](#network-devicenetworkevents).
- **Which sites were visited.** Nothing in the evidence shows this.
- **How it was installed.** The evidence shows the installer ran, but not which options were used.

---

## 📊 Part 2: KQL Hunt

Defender's logs can answer what the package couldn't. I limited the queries to the time around the known activity.

### Network: `DeviceNetworkEvents`

**Looking for:** successful connections made by Tor Browser.

```kql
DeviceNetworkEvents
| where DeviceName =~ "nelson-mde-test"
| where Timestamp between (datetime(2026-12-27 16:30:00) .. datetime(2026-12-27 18:00:00))
| where InitiatingProcessFileName =~ "tor.exe" or InitiatingProcessFolderPath contains "Tor Browser"
| project Timestamp, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName
| order by Timestamp asc
```

<p align="center">
  <img width="800" alt="DeviceNetworkEvents results showing successful connections by tor.exe on ports 443 and 9001, and firefox.exe connecting to 127.0.0.1 on port 9150" src="network-events.png" />
  <br />
  <sub><i>Five of the 18 results. Tor Browser connected successfully.</i></sub>
</p>

✅ **Confirmed:** Tor Browser didn't just open, it connected. The query returned **18 events**, and three details stand out:

| What I saw | Why it matters |
| :-- | :-- |
| `tor.exe` connected on port `9001` | This port is commonly used by Tor relays, the servers that pass Tor traffic along |
| `tor.exe` also connected on port `443` | This is the normal port for secure websites, so blocking `9001` alone wouldn't stop Tor |
| `firefox.exe` connected to `127.0.0.1` on port `9150` | This is Tor Browser passing its traffic to the Tor program on the same computer |

The random-looking web addresses are also typical of Tor, which makes up names to look like ordinary web traffic. They are **not** sites the user visited.

**When did it first connect?**

To find out, I kept only successful outside connections made by `tor.exe` and grouped them by address:

```kql
DeviceNetworkEvents
| where DeviceName =~ "nelson-mde-test"
| where Timestamp between (datetime(2026-12-27 16:30:00) .. datetime(2026-12-27 18:00:00))
| where InitiatingProcessFileName =~ "tor.exe" and ActionType == "ConnectionSuccess"
| where RemoteIP !startswith "127."
| summarize Connections = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by RemoteIP, RemotePort
| order by FirstSeen asc
```

<p align="center">
  <img width="800" alt="Query result listing the outside addresses tor.exe connected to, with the first connection at 11:05:27 AM" src="network-first-connection.png" />
  <br />
  <sub><i>First connection at 11:05:27 AM US Central (17:05:27 UTC).</i></sub>
</p>

`tor.exe` connected to **four outside addresses**, starting **21 seconds** after the browser was first opened.

### Still to Run: Files, `DeviceFileEvents`

**Looking for:** the download, the Tor files and anything the user created afterward.

```kql
DeviceFileEvents
| where DeviceName =~ "nelson-mde-test"
| where Timestamp between (datetime(2026-12-27 16:30:00) .. datetime(2026-12-27 18:00:00))
| where FileName contains "tor" or FolderPath contains "Tor Browser"
| project Timestamp, ActionType, FileName, FolderPath, SHA256
| order by Timestamp asc
```

### Still to Run: Processes, `DeviceProcessEvents`

**Looking for:** the installer's command line, and when `tor.exe` started.

```kql
DeviceProcessEvents
| where DeviceName =~ "nelson-mde-test"
| where Timestamp between (datetime(2026-12-27 16:30:00) .. datetime(2026-12-27 18:00:00))
| where FileName startswith "tor-browser" or FileName =~ "tor.exe" or FolderPath contains "Tor Browser"
| project Timestamp, FileName, FolderPath, ProcessCommandLine, SHA256
| order by Timestamp asc
```

---

## 🕒 Timeline

It took **less than a minute** to go from running the installer to being connected to Tor.

| Time (UTC) | Event | Source |
| :-: | :-- | :-- |
| Dec 27, 2026, 17:04:35 | 📦 Tor Browser 16.0.4 installer run | Prefetch |
| Dec 27, 2026, 17:05:06 | 🚀 Tor Browser first opened, 31 seconds later | Prefetch |
| Dec 27, 2026, 17:05:17 | 🔌 Tor Browser started listening on the VM itself | `DeviceNetworkEvents` |
| Dec 27, 2026, 17:05:27 | 🌐 **First connection to the Tor network** | `DeviceNetworkEvents` |
| Dec 27, 2026, 17:40:07 | 🕐 Last recorded Tor Browser activity | BAM |
| Dec 28, 2026, 15:54 | 🔎 Investigation package collected; Tor Browser not running | Process list |

---

## 🚨 Recommended Response

If this were a real workplace computer, I would:

1. **Look for the reason** Tor was used, and whether any data was moved.
2. **Report the findings** to the user's manager and the security team, separating what is proven from what isn't.
3. **Isolate the device** if there were signs of data leaving or malware. I tested this in my [VM isolation lab](https://github.com/Nmartinez167/defender-vm-isolation).
4. **Remove Tor Browser and block it** with application control, since blocking ports alone isn't enough.

---

## 🎯 Skills Demonstrated

- Finding evidence of program use in Windows Prefetch and the registry
- Confirming a finding with more than one source
- Building a timeline from forensic evidence
- Writing KQL queries for file, process and network activity
- Separating what the evidence proves from what it doesn't

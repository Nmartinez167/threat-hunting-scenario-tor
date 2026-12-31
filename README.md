<div align="center">

# 🕵️ Threat Hunt: Unauthorized Tor Browser Usage

**Hunting for Tor Browser on a Windows 11 VM with Microsoft Defender for Endpoint, forensic evidence and KQL.**

<img src="https://img.shields.io/badge/Defender_for_Endpoint-0078D4?style=for-the-badge&logo=microsoft&logoColor=white" alt="Microsoft Defender for Endpoint" />
<img src="https://img.shields.io/badge/KQL-3D3D3D?style=for-the-badge&logo=kusto&logoColor=white" alt="KQL" />
<img src="https://img.shields.io/badge/Microsoft_Azure-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white" alt="Microsoft Azure" />
<img src="https://img.shields.io/badge/Tor_Browser-7D4698?style=for-the-badge&logo=torproject&logoColor=white" alt="Tor Browser" />

</div>

---

## 📖 Scenario

In this lab scenario, management suspects that employees are using Tor Browser to get around network security controls. There are two warning signs:

- 🌐 Network logs show **unusual encrypted traffic** and **connections to known Tor entry nodes**
- 💬 Anonymous reports say employees have been **discussing ways to reach blocked sites** during work hours

**Goal:** find any Tor usage, work out what happened and report the findings.

---

## 📌 Findings

| Question | Answer | Evidence |
| :-- | :-: | :-- |
| Was Tor Browser downloaded? | ✅ Yes | `DeviceFileEvents` |
| Was it installed? | ✅ Yes, not silently | Prefetch and `DeviceProcessEvents` |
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
- **How it was installed.** The package shows the installer ran, but not which options were used. Defender's [process logs](#processes-deviceprocessevents) filled that in.

---

## 📊 Part 2: KQL Hunt

Defender's logs can answer what the package couldn't. I limited the queries to the time around the known activity.

### Files: `DeviceFileEvents`

**Looking for:** when the Tor Browser installer was downloaded.

```kql
DeviceFileEvents
| where DeviceName =~ "nelson-mde-test"
| where Timestamp between (datetime(2026-12-27 16:30:00) .. datetime(2026-12-27 18:00:00))
| where FileName startswith "tor-browser" or FileName contains "shopping"
| project Timestamp, ActionType, FileName, FolderPath
| order by Timestamp asc
```

<p align="center">
  <img width="800" alt="Defender file event showing the Tor Browser installer appearing in the Downloads folder at 11:04:22 AM" src="file-download.png" />
  <br />
  <sub><i>The installer appeared in Downloads at 11:04:22 AM US Central (17:04:22 UTC).</i></sub>
</p>

The first event is `FileRenamed`, not `FileCreated`. Browsers usually save a download under a temporary name and rename it when it finishes, so this most likely marks **the moment the download completed**. The installer was run 13 seconds later.

### Processes: `DeviceProcessEvents`

**Looking for:** how the installer was run, and whether `tor.exe` started.

```kql
DeviceProcessEvents
| where DeviceName =~ "nelson-mde-test"
| where Timestamp between (datetime(2026-12-27 16:30:00) .. datetime(2026-12-27 18:00:00))
| where FileName startswith "tor-browser" or FileName =~ "tor.exe"
| project Timestamp, FileName, ProcessCommandLine
| order by Timestamp asc
```

<p align="center">
  <img width="800" alt="Defender record showing the Tor Browser installer run at 11:04:35 AM with no extra options" src="process-installer.png" />
  <br />
  <sub><i>The installer ran at 11:04:35 AM US Central (17:04:35 UTC).</i></sub>
</p>

- **The time matches.** Defender and Prefetch both show the installer running at 17:04:35 UTC.
- **It wasn't a silent install.** The command line has no options after the file name. A silent install would normally show `/S`.
- **`tor.exe` started too.** This is the program that makes the connections to the Tor network.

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

**Where were those addresses?**

I ran one more query to look up the location of each one:

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where DeviceName =~ "nelson-mde-test"
| where InitiatingProcessFileName =~ "tor.exe" and ActionType == "ConnectionSuccess"
| where RemoteIPType == "Public"
| extend geo = geo_info_from_ip_address(RemoteIP)
| summarize Connections = count(), FirstSeen = min(Timestamp)
         by RemoteIP, RemotePort, Country = tostring(geo.country), City = tostring(geo.city)
| order by FirstSeen asc
```

<p align="center">
  <img width="800" alt="Locations of addresses tor.exe connected to: two in the United States, one of them in Chicago, and one in Almere Stad in the Netherlands" src="network-locations.png" />
  <br />
  <sub><i>Three of the four addresses: two in the United States and one in the Netherlands.</i></sub>
</p>

- **These are not the sites that were visited.** Tor passes traffic through several servers, and the VM's logs only show the ones it contacted directly. Locations are also approximate.
- **The counts are lower than in the last query.** This one keeps only records that Defender labeled as public addresses, which is a stricter filter.

---

## 🕒 Timeline

It took **just over a minute** to go from a finished download to being connected to Tor.

| Time (UTC) | Event | Source |
| :-: | :-- | :-- |
| Dec 27, 2026, 17:04:22 | 📥 Installer saved to the Downloads folder | `DeviceFileEvents` |
| Dec 27, 2026, 17:04:35 | 📦 Tor Browser 16.0.4 installer run | Prefetch and `DeviceProcessEvents` |
| Dec 27, 2026, 17:05:06 | 🚀 Tor Browser first opened, 31 seconds later | Prefetch |
| Dec 27, 2026, 17:05:17 | 🔌 Tor Browser started listening on the VM itself | `DeviceNetworkEvents` |
| Dec 27, 2026, 17:05:27 | 🌐 **First connection to the Tor network** | `DeviceNetworkEvents` |
| Dec 27, 2026, 17:40:07 | 🕐 Last recorded Tor Browser activity | BAM |
| Dec 28, 2026, 15:54 | 🔎 Investigation package collected; Tor Browser not running | Process list |

---

## 📝 Conclusion

**Tor Browser was downloaded, installed, opened and connected to the Tor network** on `nelson-mde-test`. Files, processes, network activity and Windows' own records all tell the same story.

The evidence doesn't show which sites were visited or why Tor was used. In a real case, those would be the next questions to answer.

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

<div align="center">

# 🕵️ Threat Hunt Report: Unauthorized Tor Browser Usage

**Hunting for Tor Browser activity on a corporate endpoint with Microsoft Defender for Endpoint and KQL.**

<img src="https://img.shields.io/badge/Defender_for_Endpoint-0078D4?style=for-the-badge&logo=microsoft&logoColor=white" alt="Microsoft Defender for Endpoint" />
<img src="https://img.shields.io/badge/KQL-3D3D3D?style=for-the-badge&logo=kusto&logoColor=white" alt="KQL" />
<img src="https://img.shields.io/badge/Microsoft_Azure-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white" alt="Microsoft Azure" />
<img src="https://img.shields.io/badge/Tor_Browser-7D4698?style=for-the-badge&logo=torproject&logoColor=white" alt="Tor Browser" />

</div>

---

## 🧰 Tools & Platforms

- **Windows 10 virtual machines** running in Microsoft Azure
- **Microsoft Defender for Endpoint** (EDR) for endpoint telemetry
- **Kusto Query Language (KQL)** for searching the logs
- **Tor Browser**, the application being hunted

---

## 📖 Scenario

Management suspects that employees are using the Tor Browser to get around network security controls. There are two warning signs:

- 🌐 Network logs show **unusual encrypted traffic** and **connections to known Tor entry nodes**
- 💬 Anonymous reports say employees have been **discussing ways to reach blocked sites** during work hours

**Goal:** find any Tor usage, investigate related activity and report the findings to management.

---

## 🎯 Hunt Plan

| Table | What I Looked For |
| :-- | :-- |
| `DeviceFileEvents` | Files with "tor" in the name, such as `tor.exe` and `firefox.exe` from the Tor bundle |
| `DeviceProcessEvents` | Signs the Tor Browser was installed or launched |
| `DeviceNetworkEvents` | Outbound connections over ports Tor is known to use |

---

## 🔎 Investigation

> Replace `YOUR-VM-NAME` and `YOUR-USERNAME` in the queries below with your lab VM's name and the account you tested with.

### 1. Searching `DeviceFileEvents`

I searched for files with "tor" in the name. The results show that the user downloaded a **Tor Browser installer**, then many Tor-related files appeared on the desktop, followed by a new file named **`tor-shopping-list.txt`**.

- 🕐 **First event:** `YYYY-MM-DD HH:MM:SS UTC`
- 📄 **`tor-shopping-list.txt` created:** `YYYY-MM-DD HH:MM:SS UTC`

```kql
let TargetDevice = "YOUR-VM-NAME";
let TargetUser = "YOUR-USERNAME";
DeviceFileEvents
| where DeviceName == TargetDevice
| where InitiatingProcessAccountName == TargetUser
| where FileName contains "tor"
| order by Timestamp desc
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, Account = InitiatingProcessAccountName
```

<!-- 📸 <img width="1200" alt="DeviceFileEvents results" src="YOUR_IMAGE_LINK" /> -->

---

### 2. Searching `DeviceProcessEvents` for the Installation

I searched for any command line that ran the Tor Browser installer. The results show the installer was run with the **`/S` (silent) switch**, which installs it without showing any windows or prompts.

- 🕐 **Installed:** `YYYY-MM-DD HH:MM:SS UTC`
- 📦 **Installer:** `tor-browser-windows-x86_64-portable-<version>.exe`

```kql
let TargetDevice = "YOUR-VM-NAME";
DeviceProcessEvents
| where DeviceName == TargetDevice
| where ProcessCommandLine contains "tor-browser"
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine
```

<!-- 📸 <img width="1200" alt="Silent install results" src="YOUR_IMAGE_LINK" /> -->

---

### 3. Searching `DeviceProcessEvents` for Tor Being Launched

Next I checked whether the user actually opened the browser. The results show **`tor.exe`** and **`firefox.exe`** (the Tor Browser) starting, with several more processes launched afterward.

- 🕐 **First launch:** `YYYY-MM-DD HH:MM:SS UTC`

```kql
let TargetDevice = "YOUR-VM-NAME";
DeviceProcessEvents
| where DeviceName == TargetDevice
| where FileName has_any ("tor.exe", "firefox.exe", "tor-browser.exe")
| order by Timestamp desc
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine
```

<!-- 📸 <img width="1200" alt="Tor process launch results" src="YOUR_IMAGE_LINK" /> -->

---

### 4. Searching `DeviceNetworkEvents` for Tor Connections

Finally, I looked for network connections made by the Tor processes over known Tor ports. The results confirm that **`tor.exe` connected to a remote Tor node** along with several other outbound connections.

- 🕐 **First connection:** `YYYY-MM-DD HH:MM:SS UTC`
- 🌍 **Remote IP / port:** `x.x.x.x : 9001`

```kql
let TargetDevice = "YOUR-VM-NAME";
DeviceNetworkEvents
| where DeviceName == TargetDevice
| where InitiatingProcessAccountName != "system"
| where InitiatingProcessFileName in~ ("tor.exe", "firefox.exe")
| where RemotePort in (9001, 9030, 9040, 9050, 9051, 9150, 80, 443)
| order by Timestamp desc
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessFolderPath
```

<!-- 📸 <img width="1200" alt="Tor network connection results" src="YOUR_IMAGE_LINK" /> -->

---

## 🗓️ Timeline of Events

| Time (UTC) | Event | Details |
| :-- | :-- | :-- |
| `HH:MM:SS` | 📥 **Download** | Tor Browser installer downloaded to the Downloads folder |
| `HH:MM:SS` | 📦 **Silent install** | Installer run with `/S`; Tor files written to the desktop |
| `HH:MM:SS` | ▶️ **Launch** | `tor.exe` and `firefox.exe` started |
| `HH:MM:SS` | 🌐 **Tor connection** | `tor.exe` connected to a Tor node on port `9001` |
| `HH:MM:SS` | 🌐 **More connections** | Further outbound traffic over Tor and HTTPS ports |
| `HH:MM:SS` | 📄 **File created** | `tor-shopping-list.txt` created on the desktop |

---

## 📝 Summary

The user on **`YOUR-VM-NAME`** installed the Tor Browser silently, opened it and used it to connect to the Tor network. The process and network events show the browser was actively used for anonymous browsing, not just installed. Creating `tor-shopping-list.txt` suggests the user was keeping a list of things to look up or buy through Tor.

---

## 🚨 Response Taken

- ✅ Confirmed Tor usage on endpoint **`YOUR-VM-NAME`** by user **`YOUR-USERNAME`**
- 🔒 **Isolated the device** in Microsoft Defender for Endpoint
- 📣 **Notified the user's direct manager** with the findings

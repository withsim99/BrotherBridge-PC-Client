# BrotherBridge PC Client

Use your **USB Brother printer/scanner wirelessly**. BrotherBridge turns an Android phone (connected to the printer over USB OTG) into a network print and scan host, and this PC client lets you find it, print to it, and scan from it.

[![Platform: Windows](https://img.shields.io/badge/Windows-supported-0f766e)](#platform-support)
[![Linux](https://img.shields.io/badge/Linux-coming%20soon-lightgrey)](#platform-support)
[![macOS](https://img.shields.io/badge/macOS-coming%20soon-lightgrey)](#platform-support)

- **Android host app:** <https://github.com/withsim99/brotherbridge>
- **PC client (this repo):** <https://github.com/withsim99/BrotherBridge-PC-Client>

---

## Platform support

| Platform | Status |
|----------|--------|
| **Windows 10 / 11** | Supported |
| **Linux** | Coming soon |
| **macOS** | Coming soon |

---

## Features

- **Auto-connect on start** – checks the saved device when the app opens.
- **Find printers on your network** – lists every BrotherBridge host found on the LAN with its **model, IP and port**, and a **Connect** button.
- **Attach to Windows** – adds the printer to the Windows printers list (IPP, *Microsoft IPP Class Driver*) so it works in **any app**. The app detects whether it is already attached when you connect.
- **Test Page** – prints a full diagnostic page: printer model and status, toner/drum levels, paper info, page count, firmware, host and system details, grayscale and color checks, resolution lines, alignment target, text samples, and author footer.
- **Scanner** – flatbed or ADF (simplex/duplex), color / grayscale / monochrome, 150–2400 DPI, A4 / Letter / A5 / ID card, brightness and contrast, live progress, cancel, and open-after-scan.
- **Health & Info** – toner and drum status, paper tray, page counter, firmware ID, command languages, scanner capabilities.
- **Vault tools** – check pending scans and recover vault scans.
- **Handy extras** – edit IP and port manually, open the host web UI, disconnect, collapsible CLI log, DPI-aware window.

---

## Requirements

- Windows 10 or 11
- The **BrotherBridge Android host app** running, with the printer connected to the phone via USB OTG
- PC and phone on the **same network** (default port **8631**)
- Administrator approval (UAC) when using **Attach to Windows**

---

## Installation

1. Download or build `bb-gui.exe` and `bb-cli.exe`.
2. Keep **both files in the same folder** (the GUI calls `bb-cli.exe`).
3. Start `bb-gui.exe`.

---

## Quick start

1. Start the BrotherBridge host app on your phone and connect the printer.
2. Open `bb-gui.exe` – it checks for your device automatically.
3. Pick your printer from the list and click **Connect**.
4. Click **Attach to Windows** to use it from any app, then **Test Page** to confirm printing works.
5. Open the **Scanner** tab to scan.

---

## Command-line usage

```text
bb-cli.exe discover [--port 8631]
bb-cli.exe status   [ip] [--port 8631] [--json]
bb-cli.exe health   [ip] [--port 8631] [--json]
bb-cli.exe info     [ip] [--port 8631] [--json]
bb-cli.exe attach   [ip] [--port 8631]
bb-cli.exe scan     [ip] [--port 8631] [--device-id bb_win_cli]
                    [--source FLATBED|ADF_SIMPLEX|ADF_DUPLEX]
                    [--color COLOR|GRAYSCALE|MONOCHROME] [--dpi 300]
                    [--size A4|LETTER|A5|ID_CARD] [--brightness 50] [--contrast 50]
                    [--out <folder>] [--open]
bb-cli.exe progress [ip] <jobId> [--port 8631] [--device-id bb_win_cli] [--watch] [--json]
bb-cli.exe pending  [ip] [--port 8631] [--device-id bb_win_cli] [--json]
bb-cli.exe recover  [ip] [--port 8631] [--device-id bb_win_cli] [--out <folder>] [--open]
bb-cli.exe cancel   [ip] <jobId> [--port 8631] [--device-id bb_win_cli]
```

---

## Building from source (Windows)

Both tools are single C++17 files using the Win32 API. With the Visual Studio *Developer Command Prompt* (adjust flags to your setup):

```bat
cl /std:c++17 /EHsc /O2 /DUNICODE /D_UNICODE bb_cli.cpp
cl /std:c++17 /EHsc /O2 /DUNICODE /D_UNICODE bb_gui.cpp /link /SUBSYSTEM:WINDOWS
```

Rename the outputs to `bb-cli.exe` and `bb-gui.exe` and keep them together.

---

## Troubleshooting

- **No printers found** – make sure the PC and phone are on the same network and the host app is running. Some Wi-Fi networks isolate devices from each other.
- **Attach to Windows fails** – approve the UAC prompt. If it still fails, open the log (bottom-right **Show log**) for details.
- **Test Page says the printer isn't attached** – click **Attach to Windows**. The app only prints to a printer named `BrotherBridge` that points at the connected host's IP.
- **Printer not found on a different network** – use **Tools → Edit IP & Port** to enter the host manually.

---

## Author

**utkarsh** – BrotherBridge v1.9.0

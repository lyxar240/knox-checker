# 🛡️ Knox Checker

![Platform](https://img.shields.io/badge/Platform-Android%207.0%2B-3DDC84?style=flat-square&logo=android&logoColor=white)
![Language](https://img.shields.io/badge/Kotlin-1.9-7F52FF?style=flat-square&logo=kotlin&logoColor=white)
![Package](https://img.shields.io/badge/Package-com.getswift.knoxchecker-4CAF50?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)
![Root](https://img.shields.io/badge/Root-Not%20Required-2E7D32?style=flat-square)

**Knox Checker** is a lightweight, read-only Android security & integrity diagnostic utility built in Kotlin with a classic, high-contrast dark utility interface (inspired by CPU-Z / Device Info HW).

> [!IMPORTANT]
> **100% Read-Only & Non-Destructive:** Knox Checker never modifies system partitions, never triggers bootloader/TEE fuses, and never trips Samsung Knox (`0x0`).

---

## ✨ Features

- 🔐 **Knox & Warranty Bit Inspection**
  - Reads `ro.boot.warranty_bit` / `ro.warranty_bit` (`0x0` Intact vs. `0x1` Tripped) via `android.os.SystemProperties` reflection
  - Displays Knox / One UI / SEM version (`ro.config.knox`, `ro.build.version.sem`, `ro.build.version.sep`)
  - Inspects Knox Matrix, VaultKeeper, Knox Guard (`KG`), RKP, TIMA & EM status
  - Checks bootloader flags (`verifiedbootstate`, `flash.locked`, `ro.secure`, `ro.debuggable`) & SELinux state
- 🧪 **Integrity & Tamper Checks**
  - Scans standard paths for `su` / `magisk` / `ksu` / `busybox` binaries
  - Inspects `/proc/mounts` for root/overlay traces
  - Detects known root & hooking manager packages (`Magisk`, `KernelSU`, `APatch`, `LSPosed`, `Xposed`, `Substrate`)
  - Verifies build signature & type (`release-keys` vs. `test-keys`, `user` vs. `userdebug`, `ro.adb.secure`)
- 🔑 **Hardware Security & TEE**
  - Probes `AndroidKeyStore` hardware backing (`STRONGBOX` / `TEE (Hardware)` / `SOFTWARE`)
  - Reads AVB / `vbmeta` version, hash algorithm, lock state & digest
  - Checks OEM Unlock support/allowance & ADB / Developer Options status
- 📱 **Device & Firmware Info**
  - Manufacturer, Model, SoC/Board, Bootloader & Changelist, CSC/Region, Build/PDA, Android & Security Patch level, Kernel version & Uptime
- 🖥️ **Live Security Properties & Log Terminal**
  - Extracts filtered `getprop` security flags and readable `logcat` entries
  - Instant category filters: `ALL` · `KNOX` · `AVC/SEL` · `BOOT` · `ERR`
  - One-tap **COPY** to clipboard or **SHARE** full report

---

## 🛠️ Build from Source

### Prerequisites
- JDK 17
- Android SDK (API 34)

### Build Debug APK
```bash
./gradlew assembleDebug
```
The signed debug APK will be generated at:
```text
app/build/outputs/apk/debug/app-debug.apk
```

---

## 👥 Contributors

- **[@lyxar240](https://github.com/lyxar240)** – Creator & Maintainer
- **Antigravity** – AI Coding Assistant

---

## 📄 License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for more information.

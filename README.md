<h1 align="center">🦉 OTrap</h1>

<p align="center"><b>Advanced Defensive Network Honeypot</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OTrap/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OTrap is a honeypot and deception toolkit that stands up decoy services to detect and log attacker interaction. It emulates common service banners, records connection metadata and payloads, and alerts on suspicious activity. It is intended for authorized defensive deployment on infrastructure you control.

---

## ✨ Features

- Decoy service emulation with realistic banners for common ports
- Connection logging with source, timing and payload metadata
- Alerting on interaction with the deception services
- Configurable listening ports and service profiles
- Structured log/export output for SIEM ingestion, HTML report of the events
- Offline --self-test for safe verification

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only; binding to ports below 1024 needs root

## 📥 Install

```bash
git clone https://github.com/owlsecx/OTrap.git
cd OTrap
pip install .          # installs the `OTrap` command
# or run it without installing:
python3 -m otrap
```

## 🚀 Usage

```bash
OTrap
OTrap --self-test
OTrap --help

# without installing:
python3 -m otrap --help
```

## 🗂️ Project layout

A Python package (`otrap/`): `banner`, `config`, `constants`, `deps`, `entry_point`, `help`, `helpers`, `htmlkit`, `logging`, `menu`, `modules`, `protocol_choice`, `protocols`, `rate_limiter`, `socket_helpers`, `state`, `storage`, `storage_config`, `storage_wizard`, `interrupt`, `summary`, `tcp_server`, `udp_dns`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OTrap/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).

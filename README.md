# ShadowVault Recovery

A local-first, privacy-focused Windows recovery and background service utility built with **Rust**, **Python**, **NSSM**, and **Inno Setup**.

---

## Overview

**ShadowVault Recovery** is designed to provide reliable, offline-first file recovery and system monitoring on Windows without sending user data to external cloud servers. The project combines systems-level performance with an accessible desktop dashboard and seamless Windows background service integration.

## Architecture & Tech Stack

- **Core Engine (Rust):** Built with `Cargo` (`main.rs`, `Cargo.toml`) for memory-safe, low-overhead file operations and recovery logic.
- **Desktop Interface & Dashboard (Python):** Powered by `app_ui.py` and `dashboard.py` to give users clear visibility into recovery status, service health, and local logs.
- **Windows Service Management (NSSM):** Configured as `ShadowService` using NSSM (Non-Sucking Service Manager) so critical background tasks run reliably across Windows sessions.
- **Windows Installer (Inno Setup):** Packaged via `setup.iss` into a standalone Windows installer (`ShadowVaultRecovery_Setup.exe`) for clean deployment and uninstallation.

## Repository Structure

```text
ShadowVault-Recovery/
├── src/
│   └── main.rs              # Core Rust backend & recovery engine
├── ui/
│   ├── app_ui.py            # Main desktop user interface
│   └── dashboard.py         # Status monitoring & analytics dashboard
├── installer/
│   └── setup.iss            # Inno Setup script for Windows installer
├── Cargo.toml               # Rust dependencies and build configuration
└── README.md                # Project documentation

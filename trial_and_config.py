import hashlib
import hmac
import json
import os
import secrets
import string
import subprocess
import time
import winreg
from pathlib import Path

import streamlit as st

# Dhyan dein: Ye wahi secret hai jo admin_tools\keygen.py me set hai
APP_SECRET = b"SHADOWVAULT_LICENSE_SALT_2026_CHANGE_ME"
TRIAL_DURATION_SECONDS = 10 * 60  # 10 Minutes

DATA_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "ShadowVaultRecovery"
LICENSE_FILE = DATA_DIR / "license.json"
CONFIG_FILE = DATA_DIR / "config.json"
REG_PATH = r"Software\ShadowVaultRecovery"


def _ensure_data_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def _sign(text: str) -> str:
    return hmac.new(APP_SECRET, text.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_pro_key(key_str: str) -> bool:
    """Format: SVPRO-<USERCODE>-<8_CHAR_SIG>"""
    parts = key_str.strip().upper().split("-")
    if len(parts) != 3 or parts[0] != "SVPRO" or not parts[1]:
        return False
    expected_sig = _sign(f"PRO:{parts[1]}")[:8].upper()
    return hmac.compare_digest(parts[2], expected_sig)


def _save_state(state: dict) -> None:
    _ensure_data_dir()
    payload = json.dumps(state, sort_keys=True)
    signed = json.dumps({"data": state, "sig": _sign(payload)})

    try:
        LICENSE_FILE.write_text(signed, encoding="utf-8")
    except Exception:
        pass

    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, REG_PATH) as key:
            winreg.SetValueEx(key, "State", 0, winreg.REG_SZ, signed)
    except Exception:
        pass


def _parse_signed(raw: str):
    try:
        obj = json.loads(raw)
        data = obj["data"]
        sig = obj["sig"]
        if hmac.compare_digest(sig, _sign(json.dumps(data, sort_keys=True))):
            return data
    except Exception:
        pass
    return None


def _load_state() -> dict:
    file_state = None
    reg_state = None

    if LICENSE_FILE.exists():
        try:
            file_state = _parse_signed(LICENSE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH) as key:
            raw, _ = winreg.QueryValueEx(key, "State")
            reg_state = _parse_signed(raw)
    except Exception:
        pass

    candidates = [s for s in (file_state, reg_state) if isinstance(s, dict)]
    if not candidates:
        return {}
    for c in candidates:
        if c.get("mode") == "pro":
            return c
    candidates.sort(key=lambda x: x.get("start_ts", float("inf")))
    return candidates[0]


def _generate_random_trial_key() -> str:
    chars = string.ascii_uppercase + string.digits
    p1 = "".join(secrets.choice(chars) for _ in range(4))
    p2 = "".join(secrets.choice(chars) for _ in range(4))
    return f"TRIAL-{p1}-{p2}"


def auto_detect_vault_path(preferred_path: str = "") -> str:
    if CONFIG_FILE.exists():
        try:
            cfg = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            saved = cfg.get("vault_path", "").strip()
            if saved and os.path.exists(saved):
                return saved
        except Exception:
            pass

    if preferred_path and os.path.exists(preferred_path):
        return preferred_path

    for letter in "DEFGHIJKLMNOPQRSTUVWXYZC":
        candidate = f"{letter}:\\ShadowVault"
        if os.path.exists(candidate):
            return candidate

    fallback = DATA_DIR / "LocalVault"
    fallback.mkdir(parents=True, exist_ok=True)
    return str(fallback)


def save_vault_path(path_str: str) -> None:
    _ensure_data_dir()
    try:
        CONFIG_FILE.write_text(
            json.dumps({"vault_path": path_str.strip()}, indent=2),
            encoding="utf-8",
        )
    except Exception:
        pass


def check_windows_service(service_name: str = "ShadowService") -> str:
    try:
        res = subprocess.run(
            ["sc", "query", service_name],
            capture_output=True,
            text=True,
            timeout=2,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = res.stdout.upper()
        if "RUNNING" in out:
            return "Running"
        if "STOPPED" in out:
            return "Stopped"
        return "Not Installed"
    except Exception:
        return "Not Installed"


def enforce_trial_and_setup(preferred_vault: str = "") -> dict:
    state = _load_state()
    now = int(time.time())
    mode = state.get("mode")
    trial_key = state.get("trial_key", "")

    if mode == "pro" and verify_pro_key(state.get("license_key", "")):
        st.sidebar.success("License: Full Version Active")

    elif mode == "trial":
        start_ts = int(state.get("start_ts", now))
        last_seen = int(state.get("last_seen", start_ts))
        clock_tampered = now < (last_seen - 30)
        remaining = TRIAL_DURATION_SECONDS - (now - start_ts)

        if clock_tampered or remaining <= 0:
            st.error("Aapka 10-minute Free Trial khatam ho chuka hai.")
            st.info("Full access unlock karne ke liye License Key enter karein.")
            pro_key = st.text_input("Enter License Key (Format: SVPRO-XXXX-XXXXXXXX)")
            if st.button("Activate Full License", type="primary"):
                if verify_pro_key(pro_key):
                    _save_state({"mode": "pro", "license_key": pro_key.strip().upper(), "activated_ts": now})
                    st.success("License Activate ho gaya! Reload ho raha hai...")
                    st.rerun()
                else:
                    st.error("Invalid License Key.")
            st.stop()
        else:
            state["last_seen"] = max(last_seen, now)
            _save_state(state)
            mins, secs = divmod(remaining, 60)
            st.sidebar.warning(f"Trial Active ({trial_key})\nTime Left: {mins:02d}:{secs:02d}")

    else:
        st.markdown("# 🛡️ ShadowVault Recovery — Activation")
        st.write("Bina kisi master key ke 10-minute ka free trial start karein, ya apni License Key daalein.")

        col1, col2 = st.columns(2)
        with col1:
            st.subheader("Option 1: 10-Min Free Trial")
            st.caption("Automatic random Trial Key generate hogi aur 10 minute tak dashboard test kar sakenge.")
            if st.button("Generate Random Trial Key & Start", type="primary", use_container_width=True):
                t_key = _generate_random_trial_key()
                _save_state({
                    "mode": "trial",
                    "trial_key": t_key,
                    "start_ts": now,
                    "last_seen": now,
                })
                st.success(f"Trial Key Generated: {t_key}")
                st.rerun()

        with col2:
            st.subheader("Option 2: Activate License Key")
            pro_key = st.text_input("License Key daalein", placeholder="SVPRO-USER01-XXXXXXXX")
            if st.button("Activate License", use_container_width=True):
                if verify_pro_key(pro_key):
                    _save_state({"mode": "pro", "license_key": pro_key.strip().upper(), "activated_ts": now})
                    st.success("Full License Activated!")
                    st.rerun()
                else:
                    st.error("Galat License Key hai.")

        st.stop()

    return {
        "mode": mode,
        "trial_key": trial_key,
        "vault_path": auto_detect_vault_path(preferred_vault),
        "service_status": check_windows_service("ShadowService"),
    }

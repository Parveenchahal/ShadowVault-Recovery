import hashlib
import json
import os
import urllib.error
import urllib.request
import zlib
from datetime import datetime
from pathlib import Path

import streamlit as st
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from trial_and_config import enforce_trial_and_setup, save_vault_path

# =====================================================================
# DEFAULT CONFIGURATION (Cross-PC Safe)
# =====================================================================
PREFERRED_LOCAL_VAULT = r"\\?\Volume{9516d805-fe6f-490c-b4af-87cd0910efaf}\ShadowVault"
DEFAULT_RESTORE_BASE = (
    r"D:\ShadowRestore"
    if os.path.exists("D:\\")
    else str(Path.home() / "Desktop" / "ShadowRestore")
)
DEFAULT_MAX_VAULT_MB = 1024
NONCE_LEN = 12
TEXT_EXTENSIONS = {".txt", ".csv", ".json", ".py", ".rs", ".md", ".log", ".xml", ".yaml", ".yml"}

# =====================================================================
# PAGE CONFIG & DARK SECURITY THEME
# =====================================================================
st.set_page_config(
    page_title="ShadowVault | Recovery Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
        .stApp {
            background-color: #0f172a;
            color: #e2e8f0;
        }
        [data-testid="stSidebar"] {
            background-color: #111827;
            border-right: 1px solid #1e293b;
        }
        div[data-testid="stMetric"] {
            background-color: #1e293b;
            border: 1px solid #334155;
            border-radius: 10px;
            padding: 14px 16px;
        }
        div[data-testid="stMetricLabel"] {
            color: #94a3b8 !important;
            font-size: 0.85rem;
        }
        div[data-testid="stMetricValue"] {
            color: #38bdf8 !important;
            font-weight: 700;
        }
        .vault-card {
            background-color: #1e293b;
            border: 1px solid #334155;
            border-radius: 10px;
            padding: 16px;
            margin-bottom: 12px;
        }
        .status-active {
            background-color: rgba(34, 197, 94, 0.15);
            color: #4ade80;
            border: 1px solid #22c55e;
            padding: 2px 10px;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
        }
        .status-deleted {
            background-color: rgba(239, 68, 68, 0.15);
            color: #f87171;
            border: 1px solid #ef4444;
            padding: 2px 10px;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
        }
        .status-other {
            background-color: rgba(56, 189, 248, 0.15);
            color: #38bdf8;
            border: 1px solid #0ea5e9;
            padding: 2px 10px;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
        }
        .tag-pill {
            display: inline-block;
            background-color: #0f172a;
            color: #38bdf8;
            border: 1px solid #1d4ed8;
            border-radius: 6px;
            padding: 2px 8px;
            margin: 2px 4px 2px 0;
            font-size: 0.78rem;
        }
        .stButton > button[kind="primary"] {
            background-color: #2563eb;
            color: #ffffff;
            border: none;
            border-radius: 8px;
            font-weight: 600;
        }
        .stButton > button[kind="primary"]:hover {
            background-color: #1d4ed8;
        }
    </style>
    """,
    unsafe_allow_html=True,
)

# =====================================================================
# TRIAL / LICENSE GATE & DYNAMIC PATH SETUP
# =====================================================================
app_ctx = enforce_trial_and_setup(PREFERRED_LOCAL_VAULT)


# =====================================================================
# CRYPTO, COMPRESSION & VAULT HELPERS (Exact Match with Rust main.rs)
# =====================================================================
def format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    for unit in ["KB", "MB", "GB"]:
        num_bytes /= 1024.0
        if num_bytes < 1024.0:
            return f"{num_bytes:.2f} {unit}"
    return f"{num_bytes:.2f} TB"


def resolve_shdw_path(vault_dir: str, meta: dict) -> Path:
    recorded = meta.get("shadow_file", "")
    if recorded and os.path.exists(recorded):
        return Path(recorded)
    filename = os.path.basename(recorded) if recorded else ""
    return Path(vault_dir) / filename


def decrypt_and_decompress(shdw_path: Path, passphrase: str) -> bytes:
    if not passphrase:
        raise ValueError("Master Key khali hai. Sidebar me key enter karein.")
    if not shdw_path.exists():
        raise FileNotFoundError(f"Encrypted .shdw file nahi mili: {shdw_path}")

    blob = shdw_path.read_bytes()
    if len(blob) < NONCE_LEN + 16:
        raise ValueError("Corrupted ya empty .shdw file (Temp lock file ho sakti hai).")

    key = hashlib.sha256(passphrase.encode("utf-8")).digest()
    nonce = blob[:NONCE_LEN]
    ciphertext = blob[NONCE_LEN:]

    try:
        compressed = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise ValueError("Decryption failed: Wrong Key ya file tampered hai.") from exc

    try:
        return zlib.decompress(compressed)
    except zlib.error as exc:
        raise ValueError(f"Zlib decompression failed: {exc}") from exc


def create_demo_vault_file(vault_dir: str, passphrase: str) -> None:
    """Naye PC par Trial test karne ke liye 1 real encrypted .shdw + .meta.json banata hai."""
    if not passphrase:
        raise ValueError("Demo file encrypt karne ke liye sidebar me koi bhi passphrase dalein.")

    vpath = Path(vault_dir)
    vpath.mkdir(parents=True, exist_ok=True)

    sample_text = (
        "ShadowVault Recovery — Trial Demo File\n"
        "======================================\n"
        "Ye file AES-256-GCM + Zlib compression se encrypt ki gayi hai.\n"
        "Aap isko abhi Decrypt Preview ya 1-Click Restore karke test kar sakte hain!\n"
    ).encode("utf-8")

    compressed = zlib.compress(sample_text)
    key = hashlib.sha256(passphrase.encode("utf-8")).digest()
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, compressed, None)
    blob = nonce + ciphertext

    shdw_path = vpath / "trial_demo_notes.shdw"
    meta_path = vpath / "trial_demo_notes.meta.json"
    shdw_path.write_bytes(blob)

    meta = {
        "shadow_file": str(shdw_path),
        "original_path": str(Path(DEFAULT_RESTORE_BASE) / "trial_demo_notes.txt"),
        "status": "MANUAL_BACKUP",
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "original_size_bytes": len(sample_text),
        "encrypted_size_bytes": len(blob),
        "encryption": "AES-256-GCM",
        "ai_tags": "demo, trial, security, recovery",
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")


def load_vault_entries(vault_dir: str) -> tuple[list[dict], str | None]:
    entries = []
    if not os.path.exists(vault_dir):
        return entries, f"Vault path accessible nahi hai: `{vault_dir}` (Check karein folder/VHDX mounted hai)."

    try:
        files = os.listdir(vault_dir)
    except OSError as exc:
        return entries, f"Vault read error: {exc}"

    for fname in files:
        if not fname.endswith(".meta.json"):
            continue
        meta_path = os.path.join(vault_dir, fname)
        try:
            with open(meta_path, "r", encoding="utf-8", errors="replace") as f:
                meta = json.load(f)
        except Exception:
            continue

        shdw_path = resolve_shdw_path(vault_dir, meta)
        disk_shdw_size = shdw_path.stat().st_size if shdw_path.exists() else int(meta.get("encrypted_size_bytes", 0) or 0)
        orig_size = int(meta.get("original_size_bytes", 0) or 0)
        original_path = meta.get("original_path", "Unknown")
        file_name = os.path.basename(original_path) if original_path else fname

        entries.append(
            {
                "meta_filename": fname,
                "meta_path": meta_path,
                "shdw_path": shdw_path,
                "file_name": file_name,
                "original_path": original_path,
                "status": meta.get("status", "UNKNOWN"),
                "updated_at": meta.get("updated_at", ""),
                "original_size_bytes": orig_size,
                "encrypted_size_bytes": disk_shdw_size,
                "encryption": meta.get("encryption", "AES-256-GCM"),
                "ai_tags": meta.get("ai_tags", ""),
                "is_temp_lock": file_name.startswith("~$"),
                "raw_meta": meta,
            }
        )

    entries.sort(key=lambda x: x.get("updated_at", ""), reverse=True)
    return entries, None


# =====================================================================
# OLLAMA LOCAL AI HELPERS (Optional on New PCs)
# =====================================================================
def check_ollama_status(host: str, port: int) -> tuple[bool, str]:
    url = f"http://{host}:{port}/api/tags"
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                models = [m.get("name", "") for m in data.get("models", [])]
                return True, f"Online ({len(models)} models loaded)"
    except Exception:
        return False, "Offline (Optional — Ollama not running)"
    return False, "Unreachable"


def generate_ollama_tags(text_content: str, host: str, port: int, model: str) -> str:
    snippet = text_content[:1500].strip()
    if not snippet:
        return "EMPTY_TEXT"

    url = f"http://{host}:{port}/api/generate"
    payload = json.dumps(
        {
            "model": model,
            "prompt": f"Generate 3-5 short comma-separated keywords to index this file. Reply ONLY with the keywords:\n{snippet}",
            "stream": False,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        body = json.loads(resp.read().decode("utf-8", errors="replace"))
        return body.get("response", "").strip() or "AI_OFFLINE_FALLBACK"


# =====================================================================
# SIDEBAR: SECURITY, DYNAMIC VAULT PATH & OPTIONAL OLLAMA
# =====================================================================
with st.sidebar:
    st.markdown("## 🛡️ ShadowVault")
    st.caption(f"Service Status: {app_ctx['service_status']}")
    st.divider()

    st.markdown("### 🔑 Security")
    env_key = os.environ.get("SHADOW_MASTER_KEY", "")
    default_key_val = env_key if env_key else (app_ctx["trial_key"] if app_ctx["mode"] == "trial" else "")
    master_key = st.text_input(
        "Vault Key (Master / Trial Key)",
        value=default_key_val,
        type="password",
        help="Apne vault ki key dalein (Trial mode me demo testing ke liye random Trial Key auto-filled hai).",
    )
    if env_key:
        st.success("Env key auto-loaded", icon="✅")
    elif app_ctx["mode"] == "trial":
        st.info("Trial key demo testing ke liye ready hai.", icon="ℹ️")
    else:
        st.warning("Key manually enter karein", icon="⚠️")

    st.divider()

    st.markdown("### 💾 Vault & Capacity")
    vault_dir = st.text_input("Vault Path", value=app_ctx["vault_path"])
    if st.button("Save Vault Path", use_container_width=True):
        if os.path.exists(vault_dir):
            save_vault_path(vault_dir)
            st.success("Vault path save ho gaya!")
        else:
            st.error("Ye folder is PC par nahi mila.")

    max_vault_mb = st.number_input(
        "Vault Capacity / FIFO Limit (MB)",
        min_value=64,
        max_value=1048576,
        value=DEFAULT_MAX_VAULT_MB,
        step=256,
        help="4 GB VHDX check karne ke liye 4096 MB set karein.",
    )
    hide_temp_locks = st.checkbox("Hide Office Temp Lock Files (~$)", value=True)

    st.divider()

    st.markdown("### 🤖 Local Ollama AI (Optional)")
    ai_host = st.text_input("Ollama Host", value="localhost")
    ai_port = st.number_input("Ollama Port", min_value=1, max_value=65535, value=11434)
    ai_model = st.text_input("Model Name", value="llama3.2")

    if st.button("Check Ollama Connection", use_container_width=True):
        ok, msg = check_ollama_status(ai_host, int(ai_port))
        if ok:
            st.success(f"Ollama: {msg}")
        else:
            st.warning(f"Ollama: {msg}")

    st.divider()
    if st.button("🔄 Refresh Vault", use_container_width=True):
        st.rerun()


# =====================================================================
# MAIN HEADER & STORAGE / COMPRESSION MONITOR
# =====================================================================
st.markdown("# 🛡️ ShadowVault Recovery & Storage Dashboard")
st.caption("Standalone Recovery Mode • AES-256-GCM + Zlib Compression Engine")

entries, load_error = load_vault_entries(vault_dir)

if load_error:
    st.error(load_error)
    st.info(
        "💡 **Tip:** Sidebar me sahi Vault folder path dalein, ya agar VHDX use kar rahe hain toh Admin PowerShell me mount karein:\n"
        "`Mount-DiskImage -ImagePath '<Path-to-your-vault.vhdx>'`"
    )
    st.stop()

visible_entries = [e for e in entries if not (hide_temp_locks and e["is_temp_lock"])]

# Storage & Compression Calculations
total_files = len(visible_entries)
deleted_count = sum(1 for e in visible_entries if e["status"] == "DELETED")
total_vault_bytes = sum(e["encrypted_size_bytes"] for e in visible_entries)

known_orig_entries = [e for e in visible_entries if e["original_size_bytes"] > 0]
total_orig_known = sum(e["original_size_bytes"] for e in known_orig_entries)
total_enc_known = sum(e["encrypted_size_bytes"] for e in known_orig_entries)
saved_bytes = max(0, total_orig_known - total_enc_known)
compression_pct = (saved_bytes / total_orig_known * 100.0) if total_orig_known > 0 else 0.0

max_vault_bytes = int(max_vault_mb) * 1024 * 1024
free_bytes = max(0, max_vault_bytes - total_vault_bytes)
usage_ratio = min(1.0, total_vault_bytes / max_vault_bytes) if max_vault_bytes > 0 else 0.0

# Top KPI Row
c1, c2, c3, c4 = st.columns(4)
c1.metric("📁 Backed-Up Files", f"{total_files}", f"{deleted_count} Deleted Captured")
c2.metric("📦 Original Data (Tracked)", format_size(total_orig_known))
c3.metric("🗜️ Compressed Vault Used", format_size(total_vault_bytes), f"-{compression_pct:.1f}% Saved")
c4.metric("🟢 Space Available", format_size(free_bytes), f"of {max_vault_mb} MB Limit")

st.markdown("#### 📊 Vault Storage & Compression Meter")
st.progress(
    usage_ratio,
    text=(
        f"Used: {format_size(total_vault_bytes)} / {format_size(max_vault_bytes)} "
        f"({usage_ratio * 100:.2f}%)  •  Compression Space Saved: {format_size(saved_bytes)}  •  "
        f"Available for New Files: {format_size(free_bytes)}"
    ),
)

st.divider()

# Empty Vault Helper (Especially useful on new PCs during 10-min trial)
if not visible_entries:
    st.info(f"Is Vault folder (`{vault_dir}`) me abhi koi encrypted `.shdw` backup file nahi hai.")
    if st.button("🧪 Create Sample Encrypted Demo File (Test Recovery)", type="primary"):
        try:
            create_demo_vault_file(vault_dir, master_key)
            st.success("Demo encrypted file ban gayi! Ab aap decrypt aur restore test kar sakte hain.")
            st.rerun()
        except Exception as exc:
            st.error(f"Demo creation failed: {exc}")
    st.stop()

# =====================================================================
# SEARCH & FILTER BAR
# =====================================================================
f_col1, f_col2 = st.columns([3, 1])
with f_col1:
    search_query = st.text_input(
        "🔍 Search by File Name, Path, or AI Tags",
        placeholder="e.g., notes.txt, finance, python...",
    ).strip().lower()
with f_col2:
    status_filter = st.selectbox(
        "Filter by Status",
        options=["ALL", "ACTIVE_MIRROR", "DELETED", "MANUAL_BACKUP"],
    )

filtered = []
for item in visible_entries:
    if status_filter != "ALL" and item["status"] != status_filter:
        continue
    if search_query:
        haystack = f"{item['file_name']} {item['original_path']} {item['ai_tags']} {item['meta_filename']}".lower()
        if search_query not in haystack:
            continue
    filtered.append(item)

if not filtered:
    st.info("Search/Filter se koi matching backup file nahi mili.")
    st.stop()

# =====================================================================
# SPLIT WORKSPACE: FILE LIST (LEFT) + INSPECT / DECRYPT / RESTORE (RIGHT)
# =====================================================================
left_col, right_col = st.columns([1.25, 1.35], gap="large")

with left_col:
    st.markdown(f"### 📂 Vault Files ({len(filtered)})")

    option_labels = [
        f"[{e['status']}] {e['file_name']} — {format_size(e['encrypted_size_bytes'])}"
        for e in filtered
    ]
    selected_idx = st.radio(
        "File select karein:",
        options=range(len(filtered)),
        format_func=lambda i: option_labels[i],
        label_visibility="collapsed",
    )

selected = filtered[selected_idx]

with right_col:
    st.markdown("### 🔐 File Inspector & 1-Click Recovery")

    badge_class = (
        "status-active"
        if selected["status"] == "ACTIVE_MIRROR"
        else "status-deleted"
        if selected["status"] == "DELETED"
        else "status-other"
    )
    st.markdown(
        f"""
        <div class="vault-card">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
                <span style="font-size:1.1rem; font-weight:700; color:#f8fafc;">{selected['file_name']}</span>
                <span class="{badge_class}">{selected['status']}</span>
            </div>
            <div style="font-size:0.86rem; color:#cbd5e1; line-height:1.6;">
                <b>Original Path:</b> <code>{selected['original_path']}</code><br>
                <b>Updated At:</b> {selected['updated_at'] or 'N/A'}<br>
                <b>Encryption:</b> {selected['encryption']}<br>
                <b>Size:</b> {format_size(selected['original_size_bytes']) if selected['original_size_bytes'] > 0 else 'N/A (Deleted meta reset)'}
                ➔ <b>{format_size(selected['encrypted_size_bytes'])}</b> (Vault)
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if selected["is_temp_lock"]:
        st.warning("Ye Microsoft Office ki temporary lock file (`~$`) hai — isme valid data nahi hota.")

    st.markdown("**🏷️ AI Tags**")
    raw_tags = selected.get("ai_tags", "")
    if raw_tags:
        pills = "".join(
            f'<span class="tag-pill">{t.strip()}</span>'
            for t in raw_tags.split(",")
            if t.strip()
        )
        st.markdown(pills, unsafe_allow_html=True)
    else:
        st.caption("No AI tags yet.")

    st.write("")

    default_restore_path = os.path.join(DEFAULT_RESTORE_BASE, selected["file_name"])
    custom_restore_path = st.text_input(
        "📍 Custom Restore Path (Visible Destination)",
        value=default_restore_path,
        help="Blank na chhodein — visible path dalein.",
    )

    b1, b2, b3 = st.columns(3)
    do_restore = b1.button("🔓 Decrypt & Restore", type="primary", use_container_width=True)
    do_preview = b2.button("👁️ Decrypt Preview", use_container_width=True)
    do_reindex = b3.button("🤖 AI Re-Tag", use_container_width=True)

    if do_restore:
        if not custom_restore_path.strip():
            st.error("Please ek visible Custom Restore Path dalein.")
        else:
            try:
                plain_bytes = decrypt_and_decompress(selected["shdw_path"], master_key)
                dest = Path(custom_restore_path.strip())
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(plain_bytes)
                st.success(f"File successfully decrypt aur restore ho gayi: `{dest}` ({format_size(len(plain_bytes))})")
            except Exception as exc:
                st.error(f"Restore Failed: {exc}")

    if do_preview:
        try:
            plain_bytes = decrypt_and_decompress(selected["shdw_path"], master_key)
            ext = Path(selected["file_name"]).suffix.lower()
            st.success(f"Decrypted in memory ({format_size(len(plain_bytes))}) — disk par kuch write nahi hua.")
            if ext in TEXT_EXTENSIONS:
                preview_text = plain_bytes.decode("utf-8", errors="replace")
                st.code(preview_text[:5000], language=ext.lstrip(".") or "text")
            else:
                st.info("Binary file hai — text preview available nahi hai, neeche se download kar sakte hain.")
            st.download_button(
                label=f"⬇️ Download {selected['file_name']}",
                data=plain_bytes,
                file_name=selected["file_name"],
                use_container_width=True,
            )
        except Exception as exc:
            st.error(f"Preview Failed: {exc}")

    if do_reindex:
        ext = Path(selected["file_name"]).suffix.lower()
        if ext not in TEXT_EXTENSIONS:
            st.warning("AI Tagging sirf text/code files (.txt, .csv, .json, .py, .rs, .md) ke liye supported hai.")
        else:
            ok, msg = check_ollama_status(ai_host, int(ai_port))
            if not ok:
                st.warning(f"AI Tagging skipped — {msg}")
            else:
                try:
                    with st.spinner(f"Ollama ({ai_model}) se AI tags generate ho rahe hain..."):
                        plain_bytes = decrypt_and_decompress(selected["shdw_path"], master_key)
                        text = plain_bytes.decode("utf-8", errors="replace")
                        new_tags = generate_ollama_tags(text, ai_host, int(ai_port), ai_model)

                        updated_meta = dict(selected["raw_meta"])
                        updated_meta["ai_tags"] = new_tags
                        with open(selected["meta_path"], "w", encoding="utf-8") as f:
                            json.dump(updated_meta, f, indent=2)

                    st.success(f"AI Tags updated: `{new_tags}`")
                    st.rerun()
                except Exception as exc:
                    st.error(f"AI Re-Tag Failed: {exc}")

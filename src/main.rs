use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use chrono::Local;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::ffi::c_void;
use std::fmt::Write as FmtWrite;
use std::fs::{self, create_dir_all};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::mpsc::channel;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

// =====================================================================
// WINDOWS USER-MODE BCRYPT & WINHTTP FFI (No Kernel Driver Required)
// =====================================================================
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

#[link(name = "winhttp")]
unsafe extern "system" {
    fn WinHttpOpen(
        psz_agent_w: *const u16,
        dw_access_type: u32,
        psz_proxy_w: *const u16,
        psz_proxy_bypass_w: *const u16,
        dw_flags: u32,
    ) -> *mut c_void;

    fn WinHttpConnect(
        h_session: *mut c_void,
        pswz_server_name: *const u16,
        n_server_port: u16,
        dw_reserved: u32,
    ) -> *mut c_void;

    fn WinHttpOpenRequest(
        h_connect: *mut c_void,
        pwsz_verb: *const u16,
        pwsz_object_name: *const u16,
        pwsz_version: *const u16,
        pwsz_referrer: *const u16,
        ppwsz_accept_types: *const *const u16,
        dw_flags: u32,
    ) -> *mut c_void;

    fn WinHttpSetTimeouts(
        h_internet: *mut c_void,
        n_resolve_timeout: i32,
        n_connect_timeout: i32,
        n_send_timeout: i32,
        n_receive_timeout: i32,
    ) -> i32;

    fn WinHttpSendRequest(
        h_request: *mut c_void,
        lpsz_headers: *const u16,
        dw_headers_length: u32,
        lp_optional: *const c_void,
        dw_optional_length: u32,
        dw_total_length: u32,
        dw_context: usize,
    ) -> i32;

    fn WinHttpReceiveResponse(h_request: *mut c_void, lp_reserved: *mut c_void) -> i32;

    fn WinHttpReadData(
        h_request: *mut c_void,
        lp_buffer: *mut u8,
        dw_number_of_bytes_to_read: u32,
        lpdw_number_of_bytes_read: *mut u32,
    ) -> i32;

    fn WinHttpCloseHandle(h_internet: *mut c_void) -> i32;
}

// =====================================================================
// CONFIGURATION (Client-Ready Dynamic Hidden Vault)
// =====================================================================
static VAULT_DIR_CELL: OnceLock<String> = OnceLock::new();

fn vault_dir() -> &'static str {
    VAULT_DIR_CELL
        .get()
        .map(|s| s.as_str())
        .unwrap_or(r"C:\ProgramData\ShadowVaultRecovery\LocalVault")
}

const MAX_VAULT_SIZE_MB: u64 = 3500; // 4 GB VHDX Auto-purge threshold

// Universal Client Paths
const DATA_DIR: &str = r"C:\ProgramData\ShadowVaultRecovery";
const VHDX_PATH: &str = r"C:\ProgramData\ShadowVaultRecovery\shadow_vault.vhdx";

// Pluggable AI Configuration (Local Ollama ya Custom IP/URL)
const AI_HOST: &str = "localhost";
const AI_PORT: u16 = 11434;
const AI_PATH: &str = "/api/generate";
const AI_USE_HTTPS: bool = false;
const AI_MODEL_NAME: &str = "llama3.2";
const AI_API_KEY: &str = "";

const NONCE_LEN: usize = 12; // AES-256-GCM 96-bit nonce

#[derive(Debug, Clone)]
struct ShadowMetadata {
    original_path: String,
    status: String,
    updated_at: String,
    original_size_bytes: usize,
    encrypted_size_bytes: usize,
    encryption: String,
    ai_tags: String,
    shadow_file: String,
}

// =====================================================================
// 1. SYNCHRONOUS ALL-IN-ONE SYSTEM INITIALIZER (100% User-Mode)
// =====================================================================
fn initialize_system_sync() {
    println!("[LAUNCHER] Initializing ShadowVault User-Mode Service...");
    let _ = create_dir_all(DATA_DIR);

    // Auto-create VHDX (if missing) + Letterless Mount + Detect Volume GUID
    let ps_script = format!(
        r#"
        $vhdx = '{}'
        if (-not (Test-Path $vhdx)) {{
            $dp = "create vdisk file=`"$vhdx`" maximum=4096 type=expandable`nselect vdisk file=`"$vhdx`"`nattach vdisk`nconvert gpt`ncreate partition primary`nformat fs=ntfs quick label=ShadowVault`ndetach vdisk`nexit"
            $dp | diskpart | Out-Null
        }}
        $disk = Mount-DiskImage -ImagePath $vhdx -PassThru | Get-Disk
        $parts = Get-Partition -DiskNumber $disk.Number | Where-Object {{ $_.Type -ne 'Reserved' }}
        foreach ($p in $parts) {{
            if ($p.DriveLetter) {{
                Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $p.PartitionNumber -AccessPath "$($p.DriveLetter):\" -ErrorAction SilentlyContinue
            }}
            $vol = Get-Volume -Partition $p -ErrorAction SilentlyContinue
            if ($vol -and $vol.UniqueId) {{
                Write-Output "$($vol.UniqueId)ShadowVault"
                break
            }}
        }}
        "#,
        VHDX_PATH
    );

    let detected_vault = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps_script])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with(r"\\?\Volume{"))
        .unwrap_or_else(|| format!(r"{}\LocalVault", DATA_DIR));

    let _ = create_dir_all(&detected_vault);
    let _ = VAULT_DIR_CELL.set(detected_vault.clone());

    // Save detected vault path to config.json so Desktop App auto-connects
    let cfg_path = Path::new(DATA_DIR).join("config.json");
    let cfg_json = format!(
        "{{\n  \"vault_path\": \"{}\"\n}}",
        detected_vault.replace('\\', "\\\\")
    );
    let _ = fs::write(cfg_path, cfg_json);

    println!("[LAUNCHER] Vault ready at: {}", detected_vault);
}

// =====================================================================
// 2. AES-256-GCM ENCRYPTION / DECRYPTION ENGINE
// =====================================================================
fn get_cipher() -> Result<Aes256Gcm, String> {
    let passphrase = env::var("SHADOW_MASTER_KEY")
        .unwrap_or_else(|_| "CHANGE_THIS_DEFAULT_TEST_PASSPHRASE".to_string());

    let digest = Sha256::digest(passphrase.as_bytes());
    Aes256Gcm::new_from_slice(digest.as_slice()).map_err(|e| format!("Key init error: {}", e))
}

fn generate_random_nonce() -> Result<[u8; NONCE_LEN], String> {
    let mut buf = [0u8; NONCE_LEN];
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            buf.as_mut_ptr(),
            NONCE_LEN as u32,
            0x00000002, // BCRYPT_USE_SYSTEM_PREFERRED_RNG
        )
    };
    if status < 0 {
        return Err(format!("BCryptGenRandom failed: 0x{:08X}", status as u32));
    }
    Ok(buf)
}

fn encrypt_bytes(plain_data: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = get_cipher()?;
    let nonce_bytes = generate_random_nonce()?;
    let nonce = Nonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| "Invalid nonce length".to_string())?;

    let ciphertext = cipher
        .encrypt(&nonce, plain_data)
        .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

    let mut output = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

fn decrypt_bytes(encrypted_blob: &[u8]) -> Result<Vec<u8>, String> {
    if encrypted_blob.len() < NONCE_LEN + 16 {
        return Err("Corrupted or truncated .shdw file.".to_string());
    }
    let cipher = get_cipher()?;
    let (nonce_bytes, ciphertext) = encrypted_blob.split_at(NONCE_LEN);
    let nonce =
        Nonce::try_from(nonce_bytes).map_err(|_| "Invalid nonce length".to_string())?;

    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| "Decryption failed: Wrong SHADOW_MASTER_KEY or file tampered!".to_string())
}

// =====================================================================
// 3. PLUGGABLE AI INDEXING (Built-in WinHTTP -> Local Ollama / Custom API)
// =====================================================================
fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

fn extract_json_string_field(json_text: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{}\"", key);
    let key_idx = json_text.find(&pattern)?;
    let rest = &json_text[key_idx + pattern.len()..];
    let colon_idx = rest.find(':')?;
    let after_colon = rest[colon_idx + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }

    let mut result = String::new();
    let mut chars = after_colon[1..].chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => result.push('"'),
                Some('\\') => result.push('\\'),
                Some('n') => result.push('\n'),
                Some('r') => result.push('\r'),
                Some('t') => result.push('\t'),
                Some(other) => result.push(other),
                None => break,
            }
        } else if c == '"' {
            return Some(result);
        } else {
            result.push(c);
        }
    }
    None
}

fn generate_ai_tags(text_content: &str) -> String {
    let snippet: String = text_content.chars().take(1500).collect();
    if snippet.trim().is_empty() {
        return "EMPTY_TEXT".to_string();
    }

    let prompt = format!(
        "Generate 3-5 short comma-separated keywords to index this file:\n{}",
        snippet
    );
    let body = format!(
        "{{\"model\":\"{}\",\"prompt\":\"{}\",\"stream\":false}}",
        escape_json_str(AI_MODEL_NAME),
        escape_json_str(&prompt)
    );

    let agent_w: Vec<u16> = "ShadowCore/0.2\0".encode_utf16().collect();
    let host_w: Vec<u16> = format!("{}\0", AI_HOST).encode_utf16().collect();
    let verb_w: Vec<u16> = "POST\0".encode_utf16().collect();
    let path_w: Vec<u16> = format!("{}\0", AI_PATH).encode_utf16().collect();

    let mut headers = String::from("Content-Type: application/json\r\n");
    if !AI_API_KEY.is_empty() {
        headers.push_str(&format!("Authorization: Bearer {}\r\n", AI_API_KEY));
    }
    let headers_w: Vec<u16> = format!("{}\0", headers).encode_utf16().collect();

    unsafe {
        let session = WinHttpOpen(agent_w.as_ptr(), 0, ptr::null(), ptr::null(), 0);
        if session.is_null() {
            return "AI_OFFLINE_FALLBACK".to_string();
        }
        WinHttpSetTimeouts(session, 2000, 2000, 4000, 4000);

        let connect = WinHttpConnect(session, host_w.as_ptr(), AI_PORT, 0);
        if connect.is_null() {
            WinHttpCloseHandle(session);
            return "AI_OFFLINE_FALLBACK".to_string();
        }

        let flags = if AI_USE_HTTPS { 0x00800000 } else { 0 };
        let request = WinHttpOpenRequest(
            connect,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            flags,
        );
        if request.is_null() {
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return "AI_OFFLINE_FALLBACK".to_string();
        }

        let sent = WinHttpSendRequest(
            request,
            headers_w.as_ptr(),
            (headers_w.len() - 1) as u32,
            body.as_ptr() as *const c_void,
            body.len() as u32,
            body.len() as u32,
            0,
        );

        let mut response_bytes = Vec::new();
        if sent != 0 && WinHttpReceiveResponse(request, ptr::null_mut()) != 0 {
            let mut chunk = [0u8; 4096];
            loop {
                let mut bytes_read: u32 = 0;
                if WinHttpReadData(
                    request,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut bytes_read,
                ) == 0
                    || bytes_read == 0
                {
                    break;
                }
                response_bytes.extend_from_slice(&chunk[..bytes_read as usize]);
            }
        }

        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);

        if response_bytes.is_empty() {
            return "AI_OFFLINE_FALLBACK".to_string();
        }

        let resp_str = String::from_utf8_lossy(&response_bytes);
        extract_json_string_field(&resp_str, "response")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "AI_OFFLINE_FALLBACK".to_string())
    }
}

// =====================================================================
// 4. METADATA JSON SERIALIZER / PARSER
// =====================================================================
fn metadata_to_json(m: &ShadowMetadata) -> String {
    format!(
        "{{\n  \"original_path\": \"{}\",\n  \"status\": \"{}\",\n  \"updated_at\": \"{}\",\n  \"original_size_bytes\": {},\n  \"encrypted_size_bytes\": {},\n  \"encryption\": \"{}\",\n  \"ai_tags\": \"{}\",\n  \"shadow_file\": \"{}\"\n}}\n",
        escape_json_str(&m.original_path),
        escape_json_str(&m.status),
        escape_json_str(&m.updated_at),
        m.original_size_bytes,
        m.encrypted_size_bytes,
        escape_json_str(&m.encryption),
        escape_json_str(&m.ai_tags),
        escape_json_str(&m.shadow_file)
    )
}

fn parse_metadata_json(content: &str) -> Option<ShadowMetadata> {
    Some(ShadowMetadata {
        original_path: extract_json_string_field(content, "original_path")?,
        status: extract_json_string_field(content, "status").unwrap_or_else(|| "UNKNOWN".into()),
        updated_at: extract_json_string_field(content, "updated_at").unwrap_or_default(),
        original_size_bytes: 0,
        encrypted_size_bytes: 0,
        encryption: extract_json_string_field(content, "encryption")
            .unwrap_or_else(|| "AES-256-GCM".into()),
        ai_tags: extract_json_string_field(content, "ai_tags").unwrap_or_default(),
        shadow_file: extract_json_string_field(content, "shadow_file")?,
    })
}

// =====================================================================
// 5. NOISE FILTER, RETRY READ & FIFO CLEANUP
// =====================================================================
fn should_ignore_path(path_str: &str) -> bool {
    let lower = path_str.to_lowercase();

    if lower.contains("shadowvault")
        || lower.contains("shadowrestore")
        || lower.contains("shadowbackupdestination")
        || lower.ends_with(".vhdx")
        || lower.ends_with(".vhd")
        || lower.ends_with(".shdw")
        || lower.ends_with(".lnk")
        || lower.contains("shadow wallet")
    {
        return true;
    }

    if lower.starts_with("c:\\windows\\")
        || lower.starts_with("c:\\programdata\\")
        || lower.starts_with("c:\\program files")
        || lower.contains("\\appdata\\")
        || lower.contains("\\.")
        || lower.contains("\\~$")
        || lower.contains("\\hello_rust\\target\\")
        || lower.contains("\\$recycle.bin\\")
        || lower.contains("\\system volume information\\")
        || lower.ends_with(".tmp")
        || lower.ends_with(".log")
        || lower.ends_with("desktop.ini")
    {
        return true;
    }

    false
}

fn path_hash_id(path_str: &str) -> String {
    let digest = Sha256::digest(path_str.to_lowercase().as_bytes());
    let mut hex = String::with_capacity(12);
    for b in &digest.as_slice()[..6] {
        let _ = write!(&mut hex, "{:02x}", b);
    }
    hex
}

fn read_file_with_retry(path: &Path, max_retries: u32, delay_ms: u64) -> Result<Vec<u8>, io::Error> {
    let mut last_err = io::Error::new(io::ErrorKind::Other, "Unknown read error");
    for attempt in 1..=max_retries {
        match fs::read(path) {
            Ok(data) => return Ok(data),
            Err(e) => {
                let is_busy = e.raw_os_error() == Some(32) || e.raw_os_error() == Some(33);
                last_err = e;
                if is_busy && attempt < max_retries {
                    thread::sleep(Duration::from_millis(delay_ms));
                } else {
                    break;
                }
            }
        }
    }
    Err(last_err)
}

fn enforce_storage_limit(vault_path: &Path) {
    let max_bytes = MAX_VAULT_SIZE_MB * 1024 * 1024;
    let Ok(entries) = fs::read_dir(vault_path) else {
        return;
    };

    let mut shdw_files: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
    let mut total_size: u64 = 0;

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("shdw") {
            if let Ok(meta) = entry.metadata() {
                let size = meta.len();
                let created = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                total_size += size;
                shdw_files.push((path, size, created));
            }
        }
    }

    if total_size > max_bytes {
        shdw_files.sort_by_key(|item| item.2);
        for (old_shdw, size, _) in shdw_files {
            if total_size <= max_bytes {
                break;
            }
            let _ = fs::remove_file(&old_shdw);
            let old_meta = old_shdw.with_extension("meta.json");
            let _ = fs::remove_file(old_meta);
            total_size = total_size.saturating_sub(size);
            println!(
                "[FIFO CLEANUP] Removed oldest vault entry: {:?}",
                old_shdw.file_name()
            );
        }
    }
}

// =====================================================================
// 6. ENCRYPTED SHADOW BACKUP, AUTO-ARCHIVE & DELETE MARKING
// =====================================================================
fn encrypt_and_store_file(original_path_str: &str, status_label: &str) -> bool {
    let original_path = Path::new(original_path_str);
    let raw_data = match read_file_with_retry(original_path, 5, 300) {
        Ok(data) => data,
        Err(e) => {
            if e.raw_os_error() != Some(32) && e.raw_os_error() != Some(33) {
                eprintln!("[ERROR] Read failed for {}: {}", original_path_str, e);
            }
            return false;
        }
    };

    // Step A: Lossless Zlib Compression
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    if encoder.write_all(&raw_data).is_err() {
        eprintln!("[ERROR] Compression failed for {}", original_path_str);
        return false;
    }
    let Ok(compressed_data) = encoder.finish() else {
        eprintln!("[ERROR] Compression finish failed.");
        return false;
    };

    // Step B: AES-256-GCM Encryption
    let encrypted_data = match encrypt_bytes(&compressed_data) {
        Ok(enc) => enc,
        Err(e) => {
            eprintln!("[ERROR] {}", e);
            return false;
        }
    };

    // Step C: AI Tagging (text files only)
    let ext = original_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    let ai_tags = if matches!(ext.as_str(), "txt" | "csv" | "json" | "py" | "rs" | "md") {
        let text = String::from_utf8_lossy(&raw_data);
        generate_ai_tags(&text)
    } else {
        "BINARY_FILE".to_string()
    };

    // Step D: Write .shdw and .meta.json to Hidden Vault
    let vault_path = Path::new(vault_dir());
    if let Err(e) = create_dir_all(vault_path) {
        eprintln!("[ERROR] Cannot access Hidden Vault {}: {}", vault_dir(), e);
        return false;
    }

    enforce_storage_limit(vault_path);

    let safe_name = original_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    let hash_id = path_hash_id(original_path_str);
    let base_id = format!("shadow_{}_{}", hash_id, safe_name);

    let shdw_path = vault_path.join(format!("{}.shdw", base_id));
    let meta_path = vault_path.join(format!("{}.meta.json", base_id));

    if let Err(e) = fs::write(&shdw_path, &encrypted_data) {
        eprintln!("[ERROR] Failed writing .shdw file: {}", e);
        return false;
    }

    let final_status = if status_label == "ACTIVE_MIRROR" {
        "ARCHIVED"
    } else {
        status_label
    };

    let metadata = ShadowMetadata {
        original_path: original_path_str.to_string(),
        status: final_status.to_string(),
        updated_at: Local::now().to_rfc3339(),
        original_size_bytes: raw_data.len(),
        encrypted_size_bytes: encrypted_data.len(),
        encryption: "AES-256-GCM".to_string(),
        ai_tags: ai_tags.clone(),
        shadow_file: shdw_path.to_string_lossy().to_string(),
    };

    let _ = fs::write(&meta_path, metadata_to_json(&metadata));

    println!(
        "[VAULT SAVED] {} ({}B -> {}B AES-256-GCM) | Tags: {}",
        safe_name,
        raw_data.len(),
        encrypted_data.len(),
        ai_tags
    );

    // Step E: Auto-Archive Execution (Compact & Remove Original File)
    if final_status == "ARCHIVED" {
        if let Err(e) = fs::remove_file(original_path) {
            eprintln!(
                "[ARCHIVE WARNING] Could not purge original file {}: {}",
                original_path_str, e
            );
        } else {
            println!(
                "[AUTO-ARCHIVE] Purged original file from main drive: {}",
                original_path_str
            );
        }
    }

    let _ = io::stdout().flush();
    true
}

fn handle_fs_event(path_str: &str, recent_events: &mut HashMap<String, Instant>) {
    if should_ignore_path(path_str) {
        return;
    }

    let source_path = Path::new(path_str);

    if source_path.exists() {
        if !source_path.is_file() {
            return;
        }
        let now = Instant::now();
        if let Some(&last_time) = recent_events.get(path_str) {
            if now.duration_since(last_time) < Duration::from_millis(1500) {
                return;
            }
        }
        recent_events.insert(path_str.to_string(), now);

        encrypt_and_store_file(path_str, "ACTIVE_MIRROR");
    } else {
        recent_events.remove(path_str);

        let safe_name = source_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let hash_id = path_hash_id(path_str);
        let meta_filename = format!("shadow_{}_{}.meta.json", hash_id, safe_name);
        let meta_path = Path::new(vault_dir()).join(&meta_filename);

        if let Ok(meta_str) = fs::read_to_string(&meta_path) {
            if let Some(mut metadata) = parse_metadata_json(&meta_str) {
                if metadata.status == "ARCHIVED" {
                    return;
                }
                metadata.status = "DELETED".to_string();
                metadata.updated_at = Local::now().to_rfc3339();
                let _ = fs::write(&meta_path, metadata_to_json(&metadata));
                println!(
                    "[DELETE CAPTURED] Encrypted backup preserved in Vault! Meta: {}",
                    meta_filename
                );
                let _ = io::stdout().flush();
            }
        }
    }
}

// =====================================================================
// 7. SHADOW RECOVERY (Decrypt -> Decompress -> Restore)
// =====================================================================
fn restore_file(meta_filename: &str, custom_dest: Option<String>) -> bool {
    let meta_path = Path::new(vault_dir()).join(meta_filename);
    let Ok(meta_str) = fs::read_to_string(&meta_path) else {
        eprintln!("[ERROR] Metadata file not found: {:?}", meta_path);
        return false;
    };

    let Some(metadata) = parse_metadata_json(&meta_str) else {
        eprintln!("[ERROR] Corrupted metadata JSON.");
        return false;
    };

    let fallback_shdw = Path::new(&metadata.shadow_file)
        .file_name()
        .map(|f| Path::new(vault_dir()).join(f))
        .unwrap_or_else(|| PathBuf::from(&metadata.shadow_file));

    let encrypted_blob = match fs::read(&metadata.shadow_file).or_else(|_| fs::read(&fallback_shdw))
    {
        Ok(blob) => blob,
        Err(_) => {
            eprintln!(
                "[ERROR] Encrypted .shdw file missing: {}",
                fallback_shdw.display()
            );
            return false;
        }
    };

    let compressed_data = match decrypt_bytes(&encrypted_blob) {
        Ok(dec) => dec,
        Err(e) => {
            eprintln!("[ERROR] {}", e);
            return false;
        }
    };

    let mut decoder = ZlibDecoder::new(compressed_data.as_slice());
    let mut original_data = Vec::new();
    if decoder.read_to_end(&mut original_data).is_err() {
        eprintln!("[ERROR] Zlib decompression failed.");
        return false;
    }

    let target_str = custom_dest.unwrap_or(metadata.original_path);
    let target_path = Path::new(&target_str);
    if let Some(parent) = target_path.parent() {
        let _ = create_dir_all(parent);
    }

    if let Err(e) = fs::write(target_path, original_data) {
        eprintln!(
            "[ERROR] Could not write restored file to {}: {}",
            target_str, e
        );
        return false;
    }

    println!("[RESTORED] Decrypted & recovered to: {}", target_str);
    println!("[AI TAGS]  {}", metadata.ai_tags);
    true
}

// =====================================================================
// 8. LIST BACKUPS IN VAULT
// =====================================================================
fn list_backups() {
    let vault_path = Path::new(vault_dir());
    let Ok(entries) = fs::read_dir(vault_path) else {
        println!("[INFO] ShadowVault is empty or inaccessible: {}", vault_dir());
        return;
    };

    let mut count = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.to_string_lossy().ends_with(".meta.json") {
            if let Ok(content) = fs::read_to_string(&path) {
                if let Some(meta) = parse_metadata_json(&content) {
                    count += 1;
                    println!(
                        "{}. {} | [{}] [{}] | Original: {} | Tags: {}",
                        count,
                        entry.file_name().to_string_lossy(),
                        meta.status,
                        meta.encryption,
                        meta.original_path,
                        meta.ai_tags
                    );
                }
            }
        }
    }

    if count == 0 {
        println!("[INFO] No encrypted shadow files found in {}.", vault_dir());
    }
}

// =====================================================================
// 9. USER-MODE FILE WATCHER (Works on Any Windows PC Without Driver)
// =====================================================================
fn collect_watch_directories() -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    // Custom folders via env variable (optional, semicolon-separated)
    if let Ok(custom) = env::var("SHADOW_WATCH_DIRS") {
        for part in custom.split(';') {
            let p = PathBuf::from(part.trim());
            if p.exists() && p.is_dir() {
                dirs.push(p);
            }
        }
    }

    // Automatically discover all real Windows Users' Desktop & Documents
    if let Ok(users) = fs::read_dir(r"C:\Users") {
        for entry in users.flatten() {
            let user_dir = entry.path();
            if !user_dir.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if matches!(
                name.as_str(),
                "public" | "default" | "default user" | "all users"
            ) {
                continue;
            }
            for sub in ["Desktop", "Documents", "OneDrive\\Desktop", "OneDrive\\Documents"] {
                let target = user_dir.join(sub);
                if target.exists() && target.is_dir() {
                    dirs.push(target);
                }
            }
        }
    }

    dirs
}

fn listen_user_mode_watcher() {
    if let Err(e) = create_dir_all(vault_dir()) {
        eprintln!("[FATAL] Failed to create Vault {}: {}", vault_dir(), e);
        return;
    }

    let watch_dirs = collect_watch_directories();
    if watch_dirs.is_empty() {
        eprintln!("[FATAL] No valid watch directories found.");
        return;
    }

    let (tx, rx) = channel::<notify::Result<Event>>();
    let mut watcher = match RecommendedWatcher::new(tx, Config::default()) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("[FATAL] Failed to start User-Mode watcher: {}", e);
            return;
        }
    };

    for dir in &watch_dirs {
        match watcher.watch(dir, RecursiveMode::Recursive) {
            Ok(_) => println!("[WATCHING] {}", dir.display()),
            Err(e) => eprintln!("[WARN] Could not watch {}: {}", dir.display(), e),
        }
    }

    println!("[ACTIVE] 100% User-Mode AES-256-GCM + AI Shadow Engine running.");
    println!("[VAULT]  {}\n", vault_dir());
    let _ = io::stdout().flush();

    let mut recent_events: HashMap<String, Instant> = HashMap::new();

    loop {
        match rx.recv() {
            Ok(Ok(event)) => {
                if event.kind.is_create() || event.kind.is_modify() || event.kind.is_remove() {
                    for path in event.paths {
                        if let Some(path_str) = path.to_str() {
                            handle_fs_event(path_str, &mut recent_events);
                        }
                    }
                }
            }
            Ok(Err(e)) => eprintln!("[WATCHER ERROR] {:?}", e),
            Err(e) => {
                eprintln!("[CHANNEL CLOSED] {:?}", e);
                break;
            }
        }
    }
}

// =====================================================================
// ENTRY POINT
// =====================================================================
fn main() {
    initialize_system_sync();

    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("listen");

    match cmd {
        "listen" => listen_user_mode_watcher(),
        "backup" => {
            let Some(path) = args.get(2) else {
                eprintln!("Usage: cargo run -- backup <file_path>");
                std::process::exit(1);
            };
            if !encrypt_and_store_file(path, "MANUAL_BACKUP") {
                std::process::exit(1);
            }
        }
        "restore" => {
            let Some(meta_file) = args.get(2) else {
                eprintln!("Usage: cargo run -- restore <meta.json_filename> [optional_dest_path]");
                std::process::exit(1);
            };
            let dest = args.get(3).cloned();
            if !restore_file(meta_file, dest) {
                std::process::exit(1);
            }
        }
        "list" => list_backups(),
        other => {
            eprintln!("Unknown command '{}'. Use: listen | backup | restore | list", other);
            std::process::exit(1);
        }
    }
}

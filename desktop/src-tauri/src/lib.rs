use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::{AppHandle, Manager, State};

struct LocalSqliteState {
    db_path: Mutex<PathBuf>,
}

#[derive(Serialize, Deserialize)]
pub struct StagedEvidenceInfo {
    pub original_path: String,
    pub working_copy_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub staged_at_utc: String,
}

#[derive(Serialize, Deserialize)]
pub struct LocalSyncQueueRow {
    pub id: i64,
    pub case_id: String,
    pub evidence_path: String,
    pub sha256: String,
    pub status: String,
    pub created_at: String,
}

fn init_sqlite(db_path: &Path) -> Result<(), String> {
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS local_sync_queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL,
            evidence_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS workspace_cache (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );",
    )
    .map_err(|e| e.to_string())
}

fn sha256_file(path: &Path) -> Result<(String, u64), String> {
    let mut file = File::open(path).map_err(|e| format!("Failed opening {}: {}", path.display(), e))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), meta.len()))
}

#[tauri::command]
fn inspect_and_stage_evidence(
    app: AppHandle,
    state: State<LocalSqliteState>,
    case_id: String,
    source_path: String,
) -> Result<StagedEvidenceInfo, String> {
    let src = PathBuf::from(&source_path);
    if !src.exists() || !src.is_file() {
        return Err(format!("Evidence file does not exist: {}", source_path));
    }

    let (digest, size_bytes) = sha256_file(&src)?;
    let app_dir = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    let work_dir = app_dir.join("working_copies").join(&case_id);
    fs::create_dir_all(&work_dir).map_err(|e| e.to_string())?;

    let fname = src
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("Invalid filename")?;
    let wc_path = work_dir.join(format!("{}_{}", &digest[..12], fname));
    fs::copy(&src, &wc_path).map_err(|e| format!("Failed creating working copy: {}", e))?;

    let now = Utc::now().to_rfc3339();
    let db_guard = state.db_path.lock().map_err(|_| "DB lock poisoned")?;
    let conn = Connection::open(&*db_guard).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO local_sync_queue (case_id, evidence_path, sha256, status, created_at) VALUES (?1, ?2, ?3, 'STAGED', ?4)",
        params![case_id, wc_path.to_string_lossy().to_string(), digest, now],
    )
    .map_err(|e| e.to_string())?;

    Ok(StagedEvidenceInfo {
        original_path: source_path,
        working_copy_path: wc_path.to_string_lossy().to_string(),
        sha256: digest,
        size_bytes,
        staged_at_utc: now,
    })
}

#[tauri::command]
fn list_local_sync_queue(state: State<LocalSqliteState>) -> Result<Vec<LocalSyncQueueRow>, String> {
    let db_guard = state.db_path.lock().map_err(|_| "DB lock poisoned")?;
    let conn = Connection::open(&*db_guard).map_err(|e| e.to_string())?;
    let mut stmt = conn
        .prepare("SELECT id, case_id, evidence_path, sha256, status, created_at FROM local_sync_queue ORDER BY id DESC LIMIT 100")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok(LocalSyncQueueRow {
                id: r.get(0)?,
                case_id: r.get(1)?,
                evidence_path: r.get(2)?,
                sha256: r.get(3)?,
                status: r.get(4)?,
                created_at: r.get(5)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .setup(|app| {
            let data_dir = app.path().app_local_data_dir()?;
            let db_path = data_dir.join("sherlock_local_state.sqlite3");
            init_sqlite(&db_path).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            app.manage(LocalSqliteState {
                db_path: Mutex::new(db_path),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            inspect_and_stage_evidence,
            list_local_sync_queue
        ])
        .run(tauri::generate_context!())
        .expect("error while running Agentic Sherlock AI desktop application");
}


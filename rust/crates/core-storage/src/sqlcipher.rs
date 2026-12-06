//! Minimal, safe Rust FFI wrapper over our vendored SQLCipher 4 + LibTomCrypt static library.
//!
//! Guarantees:
//! - Every database connection is immediately keyed with a 256-bit raw hex key (`PRAGMA key`)
//! - `PRAGMA temp_store = MEMORY` and `PRAGMA secure_delete = ON` are always active
//! - Verifies key validity immediately via `SELECT count(*) FROM sqlite_master`
//! - Zero raw pointers escape this module; statements and connections clean up via `Drop`.

use core_crypto::MasterKey;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

#[repr(C)]
struct sqlite3 {
    _private: [u8; 0],
}

#[repr(C)]
struct sqlite3_stmt {
    _private: [u8; 0],
}

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
const SQLITE_OPEN_FULLMUTEX: c_int = 0x0001_0000;
const SQLITE_INTEGER: c_int = 1;
const SQLITE_FLOAT: c_int = 2;
const SQLITE_TEXT: c_int = 3;
const SQLITE_BLOB: c_int = 4;
const SQLITE_NULL: c_int = 5;

type Destructor = Option<unsafe extern "C" fn(*mut c_void)>;

fn sqlite_transient() -> Destructor {
    // SAFETY: Standard SQLite sentinel value ((sqlite3_destructor_type)-1).
    unsafe { std::mem::transmute::<isize, Destructor>(-1isize) }
}

unsafe extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close_v2(db: *mut sqlite3) -> c_int;
    fn sqlite3_errmsg(db: *mut sqlite3) -> *const c_char;
    fn sqlite3_exec(
        db: *mut sqlite3,
        sql: *const c_char,
        callback: Option<unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int>,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_free(ptr: *mut c_void);
    fn sqlite3_prepare_v2(
        db: *mut sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut sqlite3_stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_step(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_finalize(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_bind_null(stmt: *mut sqlite3_stmt, idx: c_int) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut sqlite3_stmt, idx: c_int, val: i64) -> c_int;
    fn sqlite3_bind_double(stmt: *mut sqlite3_stmt, idx: c_int, val: f64) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut sqlite3_stmt,
        idx: c_int,
        val: *const c_char,
        n: c_int,
        destructor: Destructor,
    ) -> c_int;
    fn sqlite3_bind_blob(
        stmt: *mut sqlite3_stmt,
        idx: c_int,
        val: *const c_void,
        n: c_int,
        destructor: Destructor,
    ) -> c_int;
    fn sqlite3_column_count(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_column_type(stmt: *mut sqlite3_stmt, col: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut sqlite3_stmt, col: c_int) -> i64;
    fn sqlite3_column_double(stmt: *mut sqlite3_stmt, col: c_int) -> f64;
    fn sqlite3_column_text(stmt: *mut sqlite3_stmt, col: c_int) -> *const u8;
    fn sqlite3_column_blob(stmt: *mut sqlite3_stmt, col: c_int) -> *const c_void;
    fn sqlite3_column_bytes(stmt: *mut sqlite3_stmt, col: c_int) -> c_int;
    fn sqlite3_changes(db: *mut sqlite3) -> c_int;
    fn sqlite3_last_insert_rowid(db: *mut sqlite3) -> i64;
    fn sqlite3_busy_timeout(db: *mut sqlite3, ms: c_int) -> c_int;
}

#[derive(Debug, Error)]
pub enum SqlError {
    #[error("SQLCipher error ({code}): {message}")]
    Sqlite { code: i32, message: String },
    #[error("wrong vault key or corrupted encrypted database")]
    WrongKeyOrCorrupt,
    #[error("invalid SQL or NUL byte in string")]
    InvalidString,
    #[error("column index {0} out of bounds or unexpected type")]
    ColumnType(usize),
    #[error("crypto error: {0}")]
    Crypto(#[from] core_crypto::CryptoError),
}

#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl From<i64> for SqlValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}
impl From<i32> for SqlValue {
    fn from(v: i32) -> Self {
        Self::Int(v as i64)
    }
}
impl From<bool> for SqlValue {
    fn from(v: bool) -> Self {
        Self::Int(if v { 1 } else { 0 })
    }
}
impl From<f64> for SqlValue {
    fn from(v: f64) -> Self {
        Self::Float(v)
    }
}
impl From<String> for SqlValue {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}
impl From<&str> for SqlValue {
    fn from(v: &str) -> Self {
        Self::Text(v.to_owned())
    }
}
impl From<Vec<u8>> for SqlValue {
    fn from(v: Vec<u8>) -> Self {
        Self::Blob(v)
    }
}
impl<T: Into<SqlValue>> From<Option<T>> for SqlValue {
    fn from(v: Option<T>) -> Self {
        match v {
            Some(inner) => inner.into(),
            None => Self::Null,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SqlRow {
    cols: Vec<SqlValue>,
}

impl SqlRow {
    pub fn get_text(&self, idx: usize) -> Result<String, SqlError> {
        match self.cols.get(idx) {
            Some(SqlValue::Text(s)) => Ok(s.clone()),
            _ => Err(SqlError::ColumnType(idx)),
        }
    }
    pub fn get_opt_text(&self, idx: usize) -> Result<Option<String>, SqlError> {
        match self.cols.get(idx) {
            Some(SqlValue::Text(s)) => Ok(Some(s.clone())),
            Some(SqlValue::Null) => Ok(None),
            _ => Err(SqlError::ColumnType(idx)),
        }
    }
    pub fn get_i64(&self, idx: usize) -> Result<i64, SqlError> {
        match self.cols.get(idx) {
            Some(SqlValue::Int(v)) => Ok(*v),
            _ => Err(SqlError::ColumnType(idx)),
        }
    }
    pub fn get_opt_i64(&self, idx: usize) -> Result<Option<i64>, SqlError> {
        match self.cols.get(idx) {
            Some(SqlValue::Int(v)) => Ok(Some(*v)),
            Some(SqlValue::Null) => Ok(None),
            _ => Err(SqlError::ColumnType(idx)),
        }
    }
    pub fn get_f64(&self, idx: usize) -> Result<f64, SqlError> {
        match self.cols.get(idx) {
            Some(SqlValue::Float(v)) => Ok(*v),
            Some(SqlValue::Int(v)) => Ok(*v as f64),
            _ => Err(SqlError::ColumnType(idx)),
        }
    }
    pub fn get_bool(&self, idx: usize) -> Result<bool, SqlError> {
        Ok(self.get_i64(idx)? != 0)
    }
    pub fn get_blob(&self, idx: usize) -> Result<Vec<u8>, SqlError> {
        match self.cols.get(idx) {
            Some(SqlValue::Blob(b)) => Ok(b.clone()),
            _ => Err(SqlError::ColumnType(idx)),
        }
    }
}

/// Encrypted SQLCipher 4 database handle (thread-safe via SQLITE_OPEN_FULLMUTEX + caller Mutex).
pub struct SqlCipherConn {
    raw: *mut sqlite3,
}

// SAFETY: Opened with SQLITE_OPEN_FULLMUTEX and guarded by Mutex in EncryptedVaultDb.
unsafe impl Send for SqlCipherConn {}

impl SqlCipherConn {
    /// Open or create a SQLCipher 4 encrypted database at `path` keyed by `master_key`.
    pub fn open(path: &Path, master_key: &MasterKey) -> Result<Self, SqlError> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let c_path = CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| SqlError::InvalidString)?;
        let mut raw: *mut sqlite3 = std::ptr::null_mut();
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;

        let rc = unsafe { sqlite3_open_v2(c_path.as_ptr(), &mut raw, flags, std::ptr::null()) };
        if rc != SQLITE_OK || raw.is_null() {
            let msg = if !raw.is_null() {
                let err = unsafe { CStr::from_ptr(sqlite3_errmsg(raw)) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { sqlite3_close_v2(raw) };
                err
            } else {
                "failed to allocate sqlite3 handle".into()
            };
            return Err(SqlError::Sqlite { code: rc, message: msg });
        }

        let conn = Self { raw };
        unsafe { sqlite3_busy_timeout(conn.raw, 5_000) };

        // Apply 256-bit raw hex key immediately before any other SQL statement.
        let hex_key = master_key.derive_sqlcipher_hex_key()?;
        let pragma_key = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", &*hex_key));
        conn.exec_batch(&pragma_key)?;

        // Enforce SQLCipher 4 defaults + memory-only temp store + secure page overwrite on delete.
        conn.exec_batch(
            "PRAGMA cipher_compatibility = 4;\
             PRAGMA cipher_memory_security = ON;\
             PRAGMA temp_store = MEMORY;\
             PRAGMA secure_delete = ON;\
             PRAGMA foreign_keys = ON;\
             PRAGMA journal_mode = WAL;\
             PRAGMA synchronous = NORMAL;",
        )
        .map_err(|_| SqlError::WrongKeyOrCorrupt)?;

        // Force page 1 decryption now to verify key validity immediately.
        conn.query("SELECT count(*) FROM sqlite_master;", &[])
            .map_err(|_| SqlError::WrongKeyOrCorrupt)?;

        Ok(conn)
    }

    /// Open a concurrent read-only WAL connection to an existing SQLCipher 4 database so UI reads
    /// (`list_folder_messages`, `get_message_full_detail`, `search_messages`, `list_folders`) never
    /// block on background IMAP sync writes.
    pub fn open_read_only(path: &Path, master_key: &MasterKey) -> Result<Self, SqlError> {
        let c_path = CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| SqlError::InvalidString)?;
        let mut raw: *mut sqlite3 = std::ptr::null_mut();
        let flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX;

        let rc = unsafe { sqlite3_open_v2(c_path.as_ptr(), &mut raw, flags, std::ptr::null()) };
        if rc != SQLITE_OK || raw.is_null() {
            let msg = if !raw.is_null() {
                let err = unsafe { CStr::from_ptr(sqlite3_errmsg(raw)) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { sqlite3_close_v2(raw) };
                err
            } else {
                "failed to allocate read-only sqlite3 handle".into()
            };
            return Err(SqlError::Sqlite { code: rc, message: msg });
        }

        let conn = Self { raw };
        unsafe { sqlite3_busy_timeout(conn.raw, 5_000) };

        let hex_key = master_key.derive_sqlcipher_hex_key()?;
        let pragma_key = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", &*hex_key));
        conn.exec_batch(&pragma_key)?;

        conn.exec_batch(
            "PRAGMA cipher_compatibility = 4;\
             PRAGMA cipher_memory_security = ON;\
             PRAGMA temp_store = MEMORY;\
             PRAGMA query_only = ON;",
        )
        .map_err(|_| SqlError::WrongKeyOrCorrupt)?;

        conn.query("SELECT count(*) FROM sqlite_master;", &[])
            .map_err(|_| SqlError::WrongKeyOrCorrupt)?;

        Ok(conn)
    }

    /// Execute one or more semicolon-separated SQL statements with no result rows.
    pub fn exec_batch(&self, sql: &str) -> Result<(), SqlError> {
        let c_sql = CString::new(sql).map_err(|_| SqlError::InvalidString)?;
        let mut err_ptr: *mut c_char = std::ptr::null_mut();
        let rc = unsafe { sqlite3_exec(self.raw, c_sql.as_ptr(), None, std::ptr::null_mut(), &mut err_ptr) };
        if rc != SQLITE_OK {
            let msg = if !err_ptr.is_null() {
                let s = unsafe { CStr::from_ptr(err_ptr) }.to_string_lossy().into_owned();
                unsafe { sqlite3_free(err_ptr as *mut c_void) };
                s
            } else {
                self.last_error()
            };
            return Err(SqlError::Sqlite { code: rc, message: msg });
        }
        Ok(())
    }

    /// Execute a parameterized DML statement and return number of affected rows.
    pub fn execute(&self, sql: &str, params: &[SqlValue]) -> Result<usize, SqlError> {
        let stmt = self.prepare_and_bind(sql, params)?;
        let rc = unsafe { sqlite3_step(stmt.raw) };
        if rc != SQLITE_DONE && rc != SQLITE_ROW {
            return Err(SqlError::Sqlite {
                code: rc,
                message: self.last_error(),
            });
        }
        let changes = unsafe { sqlite3_changes(self.raw) };
        Ok(changes.max(0) as usize)
    }

    /// Execute a parameterized SELECT query and collect all rows.
    pub fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlRow>, SqlError> {
        let stmt = self.prepare_and_bind(sql, params)?;
        let col_count = unsafe { sqlite3_column_count(stmt.raw) } as usize;
        let mut rows = Vec::new();
        loop {
            let rc = unsafe { sqlite3_step(stmt.raw) };
            match rc {
                SQLITE_ROW => {
                    let mut cols = Vec::with_capacity(col_count);
                    for i in 0..col_count {
                        let c = i as c_int;
                        let ty = unsafe { sqlite3_column_type(stmt.raw, c) };
                        let val = match ty {
                            SQLITE_INTEGER => SqlValue::Int(unsafe { sqlite3_column_int64(stmt.raw, c) }),
                            SQLITE_FLOAT => SqlValue::Float(unsafe { sqlite3_column_double(stmt.raw, c) }),
                            SQLITE_TEXT => {
                                let ptr = unsafe { sqlite3_column_text(stmt.raw, c) };
                                let len = unsafe { sqlite3_column_bytes(stmt.raw, c) } as usize;
                                if ptr.is_null() || len == 0 {
                                    SqlValue::Text(String::new())
                                } else {
                                    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
                                    SqlValue::Text(String::from_utf8_lossy(bytes).into_owned())
                                }
                            }
                            SQLITE_BLOB => {
                                let ptr = unsafe { sqlite3_column_blob(stmt.raw, c) } as *const u8;
                                let len = unsafe { sqlite3_column_bytes(stmt.raw, c) } as usize;
                                if ptr.is_null() || len == 0 {
                                    SqlValue::Blob(Vec::new())
                                } else {
                                    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
                                    SqlValue::Blob(bytes.to_vec())
                                }
                            }
                            SQLITE_NULL | _ => SqlValue::Null,
                        };
                        cols.push(val);
                    }
                    rows.push(SqlRow { cols });
                }
                SQLITE_DONE => break,
                _ => {
                    return Err(SqlError::Sqlite {
                        code: rc,
                        message: self.last_error(),
                    });
                }
            }
        }
        Ok(rows)
    }

    pub fn last_insert_rowid(&self) -> i64 {
        unsafe { sqlite3_last_insert_rowid(self.raw) }
    }

    fn prepare_and_bind(&self, sql: &str, params: &[SqlValue]) -> Result<PreparedStmt, SqlError> {
        let c_sql = CString::new(sql).map_err(|_| SqlError::InvalidString)?;
        let mut raw_stmt: *mut sqlite3_stmt = std::ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v2(
                self.raw,
                c_sql.as_ptr(),
                -1,
                &mut raw_stmt,
                std::ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || raw_stmt.is_null() {
            return Err(SqlError::Sqlite {
                code: rc,
                message: self.last_error(),
            });
        }
        let stmt = PreparedStmt { raw: raw_stmt };
        for (i, val) in params.iter().enumerate() {
            let idx = (i + 1) as c_int;
            let brc = match val {
                SqlValue::Null => unsafe { sqlite3_bind_null(stmt.raw, idx) },
                SqlValue::Int(v) => unsafe { sqlite3_bind_int64(stmt.raw, idx, *v) },
                SqlValue::Float(v) => unsafe { sqlite3_bind_double(stmt.raw, idx, *v) },
                SqlValue::Text(s) => unsafe {
                    sqlite3_bind_text(
                        stmt.raw,
                        idx,
                        s.as_ptr() as *const c_char,
                        s.len() as c_int,
                        sqlite_transient(),
                    )
                },
                SqlValue::Blob(b) => unsafe {
                    sqlite3_bind_blob(
                        stmt.raw,
                        idx,
                        b.as_ptr() as *const c_void,
                        b.len() as c_int,
                        sqlite_transient(),
                    )
                },
            };
            if brc != SQLITE_OK {
                return Err(SqlError::Sqlite {
                    code: brc,
                    message: self.last_error(),
                });
            }
        }
        Ok(stmt)
    }

    fn last_error(&self) -> String {
        unsafe { CStr::from_ptr(sqlite3_errmsg(self.raw)) }
            .to_string_lossy()
            .into_owned()
    }
}

impl Drop for SqlCipherConn {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { sqlite3_close_v2(self.raw) };
            self.raw = std::ptr::null_mut();
        }
    }
}

struct PreparedStmt {
    raw: *mut sqlite3_stmt,
}

impl Drop for PreparedStmt {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { sqlite3_finalize(self.raw) };
            self.raw = std::ptr::null_mut();
        }
    }
}

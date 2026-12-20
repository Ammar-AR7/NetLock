use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::Path;

use netlock_domain::{DomainError, DomainResult};

#[allow(non_camel_case_types)]
pub enum sqlite3 {}
#[allow(non_camel_case_types)]
pub enum sqlite3_stmt {}

pub const SQLITE_OK: c_int = 0;
pub const SQLITE_ROW: c_int = 100;
pub const SQLITE_DONE: c_int = 101;

pub const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
pub const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
pub const SQLITE_OPEN_FULLMUTEX: c_int = 0x0001_0000;

pub const SQLITE_NULL: c_int = 5;

#[link(name = "winsqlite3")]
extern "system" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close_v2(db: *mut sqlite3) -> c_int;
    fn sqlite3_busy_timeout(db: *mut sqlite3, ms: c_int) -> c_int;
    fn sqlite3_exec(
        db: *mut sqlite3,
        sql: *const c_char,
        callback: Option<unsafe extern "system" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int>,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_free(ptr: *mut c_void);
    fn sqlite3_errmsg(db: *mut sqlite3) -> *const c_char;
    fn sqlite3_changes(db: *mut sqlite3) -> c_int;
    fn sqlite3_last_insert_rowid(db: *mut sqlite3) -> i64;
    fn sqlite3_prepare_v2(
        db: *mut sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut sqlite3_stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_step(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_finalize(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut sqlite3_stmt, idx: c_int, val: i64) -> c_int;
    fn sqlite3_bind_null(stmt: *mut sqlite3_stmt, idx: c_int) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut sqlite3_stmt,
        idx: c_int,
        val: *const c_char,
        n_bytes: c_int,
        destructor: isize,
    ) -> c_int;
    fn sqlite3_column_type(stmt: *mut sqlite3_stmt, col: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut sqlite3_stmt, col: c_int) -> i64;
    fn sqlite3_column_text(stmt: *mut sqlite3_stmt, col: c_int) -> *const u8;
    fn sqlite3_column_bytes(stmt: *mut sqlite3_stmt, col: c_int) -> c_int;
}

const SQLITE_TRANSIENT: isize = -1;

/// Safe bound SQL parameter value.
#[derive(Debug, Clone)]
pub enum SqlParam<'a> {
    Null,
    Int(i64),
    Text(&'a str),
}

impl<'a> From<i64> for SqlParam<'a> {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl<'a> From<u64> for SqlParam<'a> {
    fn from(v: u64) -> Self {
        Self::Int(v.min(i64::MAX as u64) as i64)
    }
}

impl<'a> From<u32> for SqlParam<'a> {
    fn from(v: u32) -> Self {
        Self::Int(i64::from(v))
    }
}

impl<'a> From<u16> for SqlParam<'a> {
    fn from(v: u16) -> Self {
        Self::Int(i64::from(v))
    }
}

impl<'a> From<bool> for SqlParam<'a> {
    fn from(v: bool) -> Self {
        Self::Int(if v { 1 } else { 0 })
    }
}

impl<'a> From<&'a str> for SqlParam<'a> {
    fn from(v: &'a str) -> Self {
        Self::Text(v)
    }
}

impl<'a> From<&'a String> for SqlParam<'a> {
    fn from(v: &'a String) -> Self {
        Self::Text(v.as_str())
    }
}

impl<'a> From<Option<&'a str>> for SqlParam<'a> {
    fn from(v: Option<&'a str>) -> Self {
        match v {
            Some(s) => Self::Text(s),
            None => Self::Null,
        }
    }
}

impl<'a> From<Option<&'a String>> for SqlParam<'a> {
    fn from(v: Option<&'a String>) -> Self {
        match v {
            Some(s) => Self::Text(s.as_str()),
            None => Self::Null,
        }
    }
}

impl<'a> From<Option<u64>> for SqlParam<'a> {
    fn from(v: Option<u64>) -> Self {
        match v {
            Some(n) => Self::Int(n.min(i64::MAX as u64) as i64),
            None => Self::Null,
        }
    }
}

impl<'a> From<Option<u16>> for SqlParam<'a> {
    fn from(v: Option<u16>) -> Self {
        match v {
            Some(n) => Self::Int(i64::from(n)),
            None => Self::Null,
        }
    }
}

/// Safe RAII handle around `winsqlite3.dll` (`sqlite3*`).
pub struct SqliteDb {
    raw: *mut sqlite3,
}

// Safe because `SqliteStore` guards `SqliteDb` behind a `parking_lot::Mutex` and opens with FULLMUTEX.
unsafe impl Send for SqliteDb {}

impl Drop for SqliteDb {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                let _ = sqlite3_close_v2(self.raw);
            }
            self.raw = std::ptr::null_mut();
        }
    }
}

impl SqliteDb {
    pub fn open_file(path: &Path) -> DomainResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| DomainError::Repository(format!("create db dir {}: {e}", parent.display())))?;
            }
        }
        let path_str = path.to_string_lossy();
        let db = Self::open_raw(&path_str)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;",
        )?;
        Ok(db)
    }

    pub fn open_in_memory() -> DomainResult<Self> {
        let db = Self::open_raw(":memory:")?;
        db.execute_batch("PRAGMA foreign_keys = ON;")?;
        Ok(db)
    }

    fn open_raw(target: &str) -> DomainResult<Self> {
        let c_target = CString::new(target)
            .map_err(|e| DomainError::Repository(format!("invalid sqlite path NUL: {e}")))?;
        let mut raw: *mut sqlite3 = std::ptr::null_mut();
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
        let rc = unsafe { sqlite3_open_v2(c_target.as_ptr(), &mut raw, flags, std::ptr::null()) };
        if rc != SQLITE_OK || raw.is_null() {
            let msg = if raw.is_null() {
                format!("sqlite3_open_v2 failed with code {rc}")
            } else {
                let err = unsafe { read_errmsg(raw) };
                unsafe {
                    let _ = sqlite3_close_v2(raw);
                }
                err
            };
            return Err(DomainError::Repository(msg));
        }
        unsafe {
            let _ = sqlite3_busy_timeout(raw, 5000);
        }
        Ok(Self { raw })
    }

    pub fn execute_batch(&self, sql: &str) -> DomainResult<()> {
        let c_sql = CString::new(sql)
            .map_err(|e| DomainError::Repository(format!("invalid SQL NUL: {e}")))?;
        let mut errmsg: *mut c_char = std::ptr::null_mut();
        let rc = unsafe { sqlite3_exec(self.raw, c_sql.as_ptr(), None, std::ptr::null_mut(), &mut errmsg) };
        if rc != SQLITE_OK {
            let detail = if !errmsg.is_null() {
                let s = unsafe { CStr::from_ptr(errmsg).to_string_lossy().into_owned() };
                unsafe { sqlite3_free(errmsg.cast()) };
                s
            } else {
                unsafe { read_errmsg(self.raw) }
            };
            return Err(DomainError::Repository(format!("sqlite exec failed ({rc}): {detail}")));
        }
        Ok(())
    }

    pub fn execute(&self, sql: &str, params: &[SqlParam<'_>]) -> DomainResult<()> {
        let mut stmt = self.prepare(sql)?;
        stmt.bind_all(params)?;
        stmt.step_done()
    }

    pub fn changes(&self) -> usize {
        unsafe { sqlite3_changes(self.raw).max(0) as usize }
    }

    pub fn last_insert_rowid(&self) -> i64 {
        unsafe { sqlite3_last_insert_rowid(self.raw) }
    }

    pub fn prepare(&self, sql: &str) -> DomainResult<Statement<'_>> {
        let bytes = sql.as_bytes();
        let len = c_int::try_from(bytes.len())
            .map_err(|_| DomainError::Repository("SQL statement too long".into()))?;
        let mut raw: *mut sqlite3_stmt = std::ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v2(
                self.raw,
                bytes.as_ptr().cast::<c_char>(),
                len,
                &mut raw,
                std::ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || raw.is_null() {
            return Err(DomainError::Repository(format!(
                "sqlite prepare failed ({rc}): {}",
                unsafe { read_errmsg(self.raw) }
            )));
        }
        Ok(Statement { raw, db: self })
    }

    pub fn transaction<T, F>(&self, f: F) -> DomainResult<T>
    where
        F: FnOnce(&Self) -> DomainResult<T>,
    {
        self.execute_batch("BEGIN IMMEDIATE;")?;
        match f(self) {
            Ok(val) => {
                self.execute_batch("COMMIT;")?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }
}

pub struct Statement<'db> {
    raw: *mut sqlite3_stmt,
    db: &'db SqliteDb,
}

impl Drop for Statement<'_> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                let _ = sqlite3_finalize(self.raw);
            }
            self.raw = std::ptr::null_mut();
        }
    }
}

impl Statement<'_> {
    pub fn bind_all(&mut self, params: &[SqlParam<'_>]) -> DomainResult<()> {
        for (i, param) in params.iter().enumerate() {
            let idx = c_int::try_from(i + 1)
                .map_err(|_| DomainError::Repository("too many SQL params".into()))?;
            let rc = match param {
                SqlParam::Null => unsafe { sqlite3_bind_null(self.raw, idx) },
                SqlParam::Int(v) => unsafe { sqlite3_bind_int64(self.raw, idx, *v) },
                SqlParam::Text(s) => {
                    let bytes = s.as_bytes();
                    let len = c_int::try_from(bytes.len())
                        .map_err(|_| DomainError::Repository("SQL text param too large".into()))?;
                    unsafe {
                        sqlite3_bind_text(
                            self.raw,
                            idx,
                            bytes.as_ptr().cast::<c_char>(),
                            len,
                            SQLITE_TRANSIENT,
                        )
                    }
                }
            };
            if rc != SQLITE_OK {
                return Err(DomainError::Repository(format!(
                    "sqlite bind param {idx} failed ({rc}): {}",
                    unsafe { read_errmsg(self.db.raw) }
                )));
            }
        }
        Ok(())
    }

    pub fn step_row(&mut self) -> DomainResult<bool> {
        let rc = unsafe { sqlite3_step(self.raw) };
        match rc {
            SQLITE_ROW => Ok(true),
            SQLITE_DONE => Ok(false),
            other => Err(DomainError::Repository(format!(
                "sqlite step failed ({other}): {}",
                unsafe { read_errmsg(self.db.raw) }
            ))),
        }
    }

    pub fn step_done(&mut self) -> DomainResult<()> {
        while self.step_row()? {}
        Ok(())
    }

    pub fn col_str(&self, col: usize) -> DomainResult<String> {
        self.col_opt_str(col)?
            .ok_or_else(|| DomainError::Repository(format!("unexpected NULL at column {col}")))
    }

    pub fn col_opt_str(&self, col: usize) -> DomainResult<Option<String>> {
        let idx = c_int::try_from(col)
            .map_err(|_| DomainError::Repository("column index overflow".into()))?;
        let col_type = unsafe { sqlite3_column_type(self.raw, idx) };
        if col_type == SQLITE_NULL {
            return Ok(None);
        }
        let ptr = unsafe { sqlite3_column_text(self.raw, idx) };
        if ptr.is_null() {
            return Ok(None);
        }
        let len = unsafe { sqlite3_column_bytes(self.raw, idx) };
        if len <= 0 {
            return Ok(Some(String::new()));
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        let text = String::from_utf8_lossy(slice).into_owned();
        Ok(Some(text))
    }

    pub fn col_i64(&self, col: usize) -> DomainResult<i64> {
        let idx = c_int::try_from(col)
            .map_err(|_| DomainError::Repository("column index overflow".into()))?;
        let col_type = unsafe { sqlite3_column_type(self.raw, idx) };
        if col_type == SQLITE_NULL {
            return Err(DomainError::Repository(format!("unexpected NULL integer at column {col}")));
        }
        Ok(unsafe { sqlite3_column_int64(self.raw, idx) })
    }

    pub fn col_opt_i64(&self, col: usize) -> DomainResult<Option<i64>> {
        let idx = c_int::try_from(col)
            .map_err(|_| DomainError::Repository("column index overflow".into()))?;
        let col_type = unsafe { sqlite3_column_type(self.raw, idx) };
        if col_type == SQLITE_NULL {
            return Ok(None);
        }
        Ok(Some(unsafe { sqlite3_column_int64(self.raw, idx) }))
    }

    pub fn col_bool(&self, col: usize) -> DomainResult<bool> {
        Ok(self.col_i64(col)? != 0)
    }
}

unsafe fn read_errmsg(db: *mut sqlite3) -> String {
    let ptr = sqlite3_errmsg(db);
    if ptr.is_null() {
        return "unknown sqlite error".to_string();
    }
    CStr::from_ptr(ptr).to_string_lossy().into_owned()
}

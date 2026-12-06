//! Encrypted SQLCipher 4 storage for Calendars, CalDAV Events, CardDAV Address Books,
//! Saved Contacts, and Outlook-style Remembered Contacts (auto-learned memory lists).

use crate::sqlcipher::SqlCipherConn;
use crate::{EncryptedStore, StorageError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalendarRow {
    pub id: String,
    pub account_id: String,
    pub href: String,
    pub display_name: String,
    pub color_hex: String,
    pub is_read_only: bool,
    pub is_default: bool,
    pub ctag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalendarEventRow {
    pub id: String,
    pub account_id: String,
    pub calendar_href: String,
    pub calendar_name: String,
    pub event_uid: String,
    pub resource_href: Option<String>,
    pub etag: Option<String>,
    pub summary: String,
    pub description: String,
    pub location: String,
    pub start_unix: i64,
    pub end_unix: i64,
    pub all_day: bool,
    pub organizer: Option<String>,
    pub attendees_json: String,
    pub rrule: Option<String>,
    pub status: String,
    pub raw_ics: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressBookRow {
    pub id: String,
    pub account_id: String,
    pub href: String,
    pub display_name: String,
    pub kind: String, // "personal" | "collected" | "directory" | "shared" | "local"
    pub is_read_only: bool,
    pub ctag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactRow {
    pub id: String,
    pub account_id: String,
    pub address_book_href: String,
    pub contact_uid: String,
    pub resource_href: Option<String>,
    pub etag: Option<String>,
    pub tier: String, // "saved" | "remembered" | "directory"
    pub display_name: String,
    pub email: String,
    pub additional_emails_json: String,
    pub phones_json: String,
    pub organization: String,
    pub title: String,
    pub notes: String,
    pub interaction_count: i64,
    pub last_interacted_at: i64,
    pub suppressed: bool,
    pub raw_vcard: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactSuggestionRow {
    pub contact_id: String,
    pub display_name: String,
    pub email: String,
    pub tier: String,
    pub organization: String,
    pub interaction_count: i64,
    pub last_interacted_at: i64,
}

pub(crate) fn ensure_pim_schema(conn: &SqlCipherConn) {
    let stmts = [
        r#"CREATE TABLE IF NOT EXISTS calendars (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            href TEXT NOT NULL,
            display_name TEXT NOT NULL,
            color_hex TEXT NOT NULL DEFAULT '#4F8CFF',
            is_read_only INTEGER NOT NULL DEFAULT 0,
            is_default INTEGER NOT NULL DEFAULT 0,
            ctag TEXT,
            updated_at INTEGER NOT NULL,
            UNIQUE(account_id, href)
        )"#,
        "ALTER TABLE caldav_events ADD COLUMN description TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE caldav_events ADD COLUMN organizer TEXT",
        "ALTER TABLE caldav_events ADD COLUMN attendees_json TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE caldav_events ADD COLUMN rrule TEXT",
        "ALTER TABLE caldav_events ADD COLUMN all_day INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE caldav_events ADD COLUMN status TEXT NOT NULL DEFAULT 'CONFIRMED'",
        "ALTER TABLE caldav_events ADD COLUMN resource_href TEXT",
        "ALTER TABLE caldav_events ADD COLUMN calendar_name TEXT NOT NULL DEFAULT 'Personal'",
        "ALTER TABLE caldav_events ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0",
        "CREATE INDEX IF NOT EXISTS idx_caldav_events_account_time ON caldav_events(account_id, start_unix, end_unix)",
        r#"CREATE TABLE IF NOT EXISTS address_books (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            href TEXT NOT NULL,
            display_name TEXT NOT NULL,
            kind TEXT NOT NULL DEFAULT 'personal',
            is_read_only INTEGER NOT NULL DEFAULT 0,
            ctag TEXT,
            updated_at INTEGER NOT NULL,
            UNIQUE(account_id, href)
        )"#,
        r#"CREATE TABLE IF NOT EXISTS contacts (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            address_book_href TEXT NOT NULL,
            contact_uid TEXT NOT NULL,
            resource_href TEXT,
            etag TEXT,
            tier TEXT NOT NULL DEFAULT 'saved',
            display_name TEXT NOT NULL,
            email TEXT NOT NULL DEFAULT '',
            additional_emails_json TEXT NOT NULL DEFAULT '[]',
            phones_json TEXT NOT NULL DEFAULT '[]',
            organization TEXT NOT NULL DEFAULT '',
            title TEXT NOT NULL DEFAULT '',
            notes TEXT NOT NULL DEFAULT '',
            interaction_count INTEGER NOT NULL DEFAULT 0,
            last_interacted_at INTEGER NOT NULL DEFAULT 0,
            suppressed INTEGER NOT NULL DEFAULT 0,
            raw_vcard TEXT NOT NULL DEFAULT '',
            updated_at INTEGER NOT NULL,
            UNIQUE(account_id, address_book_href, contact_uid)
        )"#,
        "CREATE INDEX IF NOT EXISTS idx_contacts_account_email ON contacts(account_id, email)",
        "CREATE INDEX IF NOT EXISTS idx_contacts_account_rank ON contacts(account_id, suppressed, tier, interaction_count DESC, last_interacted_at DESC)",
        r#"CREATE VIRTUAL TABLE IF NOT EXISTS contacts_fts USING fts5(
            contact_id UNINDEXED,
            display_name,
            email,
            organization,
            notes,
            tokenize='unicode61'
        )"#,
    ];
    for sql in stmts {
        let _ = conn.exec_batch(sql);
    }
}

impl EncryptedStore {
    // =========================================================================
    // Calendars & Events
    // =========================================================================

    pub fn upsert_calendar(&self, cal: &CalendarRow) -> Result<(), StorageError> {
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            r#"INSERT INTO calendars
                (id, account_id, href, display_name, color_hex, is_read_only, is_default, ctag, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
               ON CONFLICT(account_id, href) DO UPDATE SET
                 display_name = excluded.display_name,
                 color_hex = excluded.color_hex,
                 is_read_only = excluded.is_read_only,
                 is_default = excluded.is_default,
                 ctag = COALESCE(excluded.ctag, calendars.ctag),
                 updated_at = excluded.updated_at"#,
            &[
                cal.id.as_str().into(),
                cal.account_id.as_str().into(),
                cal.href.as_str().into(),
                cal.display_name.as_str().into(),
                cal.color_hex.as_str().into(),
                (if cal.is_read_only { 1i64 } else { 0i64 }).into(),
                (if cal.is_default { 1i64 } else { 0i64 }).into(),
                cal.ctag.clone().into(),
                now.into(),
            ],
        )?;
        Ok(())
    }

    pub fn list_calendars(&self, account_id: &str) -> Result<Vec<CalendarRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, href, display_name, color_hex, is_read_only, is_default, ctag
                 FROM calendars
                WHERE account_id = ?1
                ORDER BY is_default DESC, display_name ASC"#,
            &[account_id.into()],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(CalendarRow {
                id: r.get_text(0)?,
                account_id: r.get_text(1)?,
                href: r.get_text(2)?,
                display_name: r.get_text(3)?,
                color_hex: r.get_text(4)?,
                is_read_only: r.get_i64(5)? != 0,
                is_default: r.get_i64(6)? != 0,
                ctag: r.get_opt_text(7)?,
            });
        }
        Ok(out)
    }

    pub fn upsert_calendar_event(&self, ev: &CalendarEventRow) -> Result<(), StorageError> {
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            r#"INSERT INTO caldav_events
                (id, account_id, calendar_href, event_uid, etag, summary, start_unix, end_unix,
                 location, raw_ics, description, organizer, attendees_json, rrule, all_day,
                 status, resource_href, calendar_name, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
               ON CONFLICT(account_id, event_uid) DO UPDATE SET
                 calendar_href = excluded.calendar_href,
                 calendar_name = excluded.calendar_name,
                 etag = COALESCE(excluded.etag, caldav_events.etag),
                 resource_href = COALESCE(excluded.resource_href, caldav_events.resource_href),
                 summary = excluded.summary,
                 description = excluded.description,
                 location = excluded.location,
                 start_unix = excluded.start_unix,
                 end_unix = excluded.end_unix,
                 all_day = excluded.all_day,
                 organizer = excluded.organizer,
                 attendees_json = excluded.attendees_json,
                 rrule = excluded.rrule,
                 status = excluded.status,
                 raw_ics = excluded.raw_ics,
                 updated_at = excluded.updated_at"#,
            &[
                ev.id.as_str().into(),
                ev.account_id.as_str().into(),
                ev.calendar_href.as_str().into(),
                ev.event_uid.as_str().into(),
                ev.etag.clone().into(),
                ev.summary.as_str().into(),
                ev.start_unix.into(),
                ev.end_unix.into(),
                Some(ev.location.clone()).into(),
                ev.raw_ics.as_str().into(),
                ev.description.as_str().into(),
                ev.organizer.clone().into(),
                ev.attendees_json.as_str().into(),
                ev.rrule.clone().into(),
                (if ev.all_day { 1i64 } else { 0i64 }).into(),
                ev.status.as_str().into(),
                ev.resource_href.clone().into(),
                ev.calendar_name.as_str().into(),
                now.into(),
            ],
        )?;
        Ok(())
    }

    pub fn list_calendar_events(
        &self,
        account_id: &str,
    ) -> Result<Vec<CalendarEventRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, calendar_href, calendar_name, event_uid, resource_href, etag,
                      summary, description, COALESCE(location, ''), start_unix, end_unix, all_day,
                      organizer, attendees_json, rrule, status, raw_ics
                 FROM caldav_events
                WHERE account_id = ?1
                ORDER BY start_unix ASC"#,
            &[account_id.into()],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(CalendarEventRow {
                id: r.get_text(0)?,
                account_id: r.get_text(1)?,
                calendar_href: r.get_text(2)?,
                calendar_name: r.get_text(3)?,
                event_uid: r.get_text(4)?,
                resource_href: r.get_opt_text(5)?,
                etag: r.get_opt_text(6)?,
                summary: r.get_text(7)?,
                description: r.get_text(8)?,
                location: r.get_text(9)?,
                start_unix: r.get_i64(10)?,
                end_unix: r.get_i64(11)?,
                all_day: r.get_i64(12)? != 0,
                organizer: r.get_opt_text(13)?,
                attendees_json: r.get_text(14)?,
                rrule: r.get_opt_text(15)?,
                status: r.get_text(16)?,
                raw_ics: r.get_text(17)?,
            });
        }
        Ok(out)
    }

    pub fn get_calendar_event(&self, event_id: &str) -> Result<Option<CalendarEventRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, calendar_href, calendar_name, event_uid, resource_href, etag,
                      summary, description, COALESCE(location, ''), start_unix, end_unix, all_day,
                      organizer, attendees_json, rrule, status, raw_ics
                 FROM caldav_events
                WHERE id = ?1 LIMIT 1"#,
            &[event_id.into()],
        )?;
        if let Some(r) = rows.first() {
            return Ok(Some(CalendarEventRow {
                id: r.get_text(0)?,
                account_id: r.get_text(1)?,
                calendar_href: r.get_text(2)?,
                calendar_name: r.get_text(3)?,
                event_uid: r.get_text(4)?,
                resource_href: r.get_opt_text(5)?,
                etag: r.get_opt_text(6)?,
                summary: r.get_text(7)?,
                description: r.get_text(8)?,
                location: r.get_text(9)?,
                start_unix: r.get_i64(10)?,
                end_unix: r.get_i64(11)?,
                all_day: r.get_i64(12)? != 0,
                organizer: r.get_opt_text(13)?,
                attendees_json: r.get_text(14)?,
                rrule: r.get_opt_text(15)?,
                status: r.get_text(16)?,
                raw_ics: r.get_text(17)?,
            }));
        }
        Ok(None)
    }

    pub fn delete_calendar_event(&self, event_id: &str) -> Result<(), StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute("DELETE FROM caldav_events WHERE id = ?1", &[event_id.into()])?;
        Ok(())
    }

    pub fn list_calendar_event_etags(
        &self,
        account_id: &str,
        calendar_href: &str,
    ) -> Result<HashMap<String, Option<String>>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT resource_href, etag FROM caldav_events WHERE account_id = ?1 AND calendar_href = ?2 AND resource_href IS NOT NULL",
            &[account_id.into(), calendar_href.into()],
        )?;
        let mut map = HashMap::with_capacity(rows.len());
        for r in rows {
            if let Some(href) = r.get_opt_text(0)? {
                map.insert(href, r.get_opt_text(1)?);
            }
        }
        Ok(map)
    }

    pub fn delete_calendar_event_by_href(
        &self,
        account_id: &str,
        resource_href: &str,
    ) -> Result<(), StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            "DELETE FROM caldav_events WHERE account_id = ?1 AND resource_href = ?2",
            &[account_id.into(), resource_href.into()],
        )?;
        Ok(())
    }

    // =========================================================================
    // Address Books, Contacts & Outlook-Style Remembered Contacts (Memory List)
    // =========================================================================

    pub fn upsert_address_book(&self, book: &AddressBookRow) -> Result<(), StorageError> {
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            r#"INSERT INTO address_books
                (id, account_id, href, display_name, kind, is_read_only, ctag, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
               ON CONFLICT(account_id, href) DO UPDATE SET
                 display_name = excluded.display_name,
                 kind = excluded.kind,
                 is_read_only = excluded.is_read_only,
                 ctag = COALESCE(excluded.ctag, address_books.ctag),
                 updated_at = excluded.updated_at"#,
            &[
                book.id.as_str().into(),
                book.account_id.as_str().into(),
                book.href.as_str().into(),
                book.display_name.as_str().into(),
                book.kind.as_str().into(),
                (if book.is_read_only { 1i64 } else { 0i64 }).into(),
                book.ctag.clone().into(),
                now.into(),
            ],
        )?;
        Ok(())
    }

    pub fn list_address_books(&self, account_id: &str) -> Result<Vec<AddressBookRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, href, display_name, kind, is_read_only, ctag
                 FROM address_books
                WHERE account_id = ?1
                ORDER BY CASE kind WHEN 'personal' THEN 0 WHEN 'collected' THEN 1 WHEN 'shared' THEN 2 ELSE 3 END, display_name ASC"#,
            &[account_id.into()],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(AddressBookRow {
                id: r.get_text(0)?,
                account_id: r.get_text(1)?,
                href: r.get_text(2)?,
                display_name: r.get_text(3)?,
                kind: r.get_text(4)?,
                is_read_only: r.get_i64(5)? != 0,
                ctag: r.get_opt_text(6)?,
            });
        }
        Ok(out)
    }

    pub fn upsert_contact(&self, c: &ContactRow) -> Result<(), StorageError> {
        let now = chrono::Utc::now().timestamp();
        let norm_email = c.email.trim().to_ascii_lowercase();
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            r#"INSERT INTO contacts
                (id, account_id, address_book_href, contact_uid, resource_href, etag, tier,
                 display_name, email, additional_emails_json, phones_json, organization, title,
                 notes, interaction_count, last_interacted_at, suppressed, raw_vcard, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
               ON CONFLICT(account_id, address_book_href, contact_uid) DO UPDATE SET
                 resource_href = COALESCE(excluded.resource_href, contacts.resource_href),
                 etag = COALESCE(excluded.etag, contacts.etag),
                 tier = excluded.tier,
                 display_name = excluded.display_name,
                 email = excluded.email,
                 additional_emails_json = excluded.additional_emails_json,
                 phones_json = excluded.phones_json,
                 organization = excluded.organization,
                 title = excluded.title,
                 notes = excluded.notes,
                 interaction_count = MAX(contacts.interaction_count, excluded.interaction_count),
                 last_interacted_at = MAX(contacts.last_interacted_at, excluded.last_interacted_at),
                 suppressed = excluded.suppressed,
                 raw_vcard = excluded.raw_vcard,
                 updated_at = excluded.updated_at"#,
            &[
                c.id.as_str().into(),
                c.account_id.as_str().into(),
                c.address_book_href.as_str().into(),
                c.contact_uid.as_str().into(),
                c.resource_href.clone().into(),
                c.etag.clone().into(),
                c.tier.as_str().into(),
                c.display_name.as_str().into(),
                norm_email.as_str().into(),
                c.additional_emails_json.as_str().into(),
                c.phones_json.as_str().into(),
                c.organization.as_str().into(),
                c.title.as_str().into(),
                c.notes.as_str().into(),
                c.interaction_count.into(),
                c.last_interacted_at.into(),
                (if c.suppressed { 1i64 } else { 0i64 }).into(),
                c.raw_vcard.as_str().into(),
                now.into(),
            ],
        )?;

        // Keep FTS index synchronized
        let effective_id_rows = db.query(
            "SELECT id FROM contacts WHERE account_id = ?1 AND address_book_href = ?2 AND contact_uid = ?3 LIMIT 1",
            &[
                c.account_id.as_str().into(),
                c.address_book_href.as_str().into(),
                c.contact_uid.as_str().into(),
            ],
        )?;
        let fts_id = effective_id_rows
            .first()
            .and_then(|r| r.get_text(0).ok())
            .unwrap_or_else(|| c.id.clone());
        let _ = db.execute("DELETE FROM contacts_fts WHERE contact_id = ?1", &[fts_id.as_str().into()]);
        if !c.suppressed {
            let _ = db.execute(
                "INSERT INTO contacts_fts (contact_id, display_name, email, organization, notes) VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    fts_id.as_str().into(),
                    c.display_name.as_str().into(),
                    norm_email.as_str().into(),
                    c.organization.as_str().into(),
                    c.notes.as_str().into(),
                ],
            );
        }
        Ok(())
    }

    pub fn list_contacts(
        &self,
        account_id: &str,
        tier_filter: Option<&str>,
        query: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ContactRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let q = query.map(str::trim).unwrap_or("");
        let tier = tier_filter.map(str::trim).filter(|t| !t.is_empty() && *t != "all");
        let lim = (limit.clamp(1, 500)) as i64;

        let rows = if q.is_empty() {
            if let Some(t) = tier {
                db.query(
                    r#"SELECT id, account_id, address_book_href, contact_uid, resource_href, etag,
                              tier, display_name, email, additional_emails_json, phones_json,
                              organization, title, notes, interaction_count, last_interacted_at,
                              suppressed, raw_vcard
                         FROM contacts
                        WHERE account_id = ?1 AND suppressed = 0 AND tier = ?2
                        ORDER BY CASE tier WHEN 'saved' THEN 0 WHEN 'remembered' THEN 1 ELSE 2 END,
                                 interaction_count DESC, last_interacted_at DESC, lower(display_name) ASC
                        LIMIT ?3"#,
                    &[account_id.into(), t.into(), lim.into()],
                )?
            } else {
                db.query(
                    r#"SELECT id, account_id, address_book_href, contact_uid, resource_href, etag,
                              tier, display_name, email, additional_emails_json, phones_json,
                              organization, title, notes, interaction_count, last_interacted_at,
                              suppressed, raw_vcard
                         FROM contacts
                        WHERE account_id = ?1 AND suppressed = 0
                        ORDER BY CASE tier WHEN 'saved' THEN 0 WHEN 'remembered' THEN 1 ELSE 2 END,
                                 interaction_count DESC, last_interacted_at DESC, lower(display_name) ASC
                        LIMIT ?2"#,
                    &[account_id.into(), lim.into()],
                )?
            }
        } else {
            let pattern = format!("%{}%", q.to_ascii_lowercase());
            if let Some(t) = tier {
                db.query(
                    r#"SELECT id, account_id, address_book_href, contact_uid, resource_href, etag,
                              tier, display_name, email, additional_emails_json, phones_json,
                              organization, title, notes, interaction_count, last_interacted_at,
                              suppressed, raw_vcard
                         FROM contacts
                        WHERE account_id = ?1 AND suppressed = 0 AND tier = ?2
                          AND (lower(display_name) LIKE ?3 OR lower(email) LIKE ?3 OR lower(organization) LIKE ?3 OR lower(notes) LIKE ?3)
                        ORDER BY interaction_count DESC, last_interacted_at DESC, lower(display_name) ASC
                        LIMIT ?4"#,
                    &[account_id.into(), t.into(), pattern.as_str().into(), lim.into()],
                )?
            } else {
                db.query(
                    r#"SELECT id, account_id, address_book_href, contact_uid, resource_href, etag,
                              tier, display_name, email, additional_emails_json, phones_json,
                              organization, title, notes, interaction_count, last_interacted_at,
                              suppressed, raw_vcard
                         FROM contacts
                        WHERE account_id = ?1 AND suppressed = 0
                          AND (lower(display_name) LIKE ?2 OR lower(email) LIKE ?2 OR lower(organization) LIKE ?2 OR lower(notes) LIKE ?2)
                        ORDER BY CASE tier WHEN 'saved' THEN 0 WHEN 'remembered' THEN 1 ELSE 2 END,
                                 interaction_count DESC, last_interacted_at DESC, lower(display_name) ASC
                        LIMIT ?3"#,
                    &[account_id.into(), pattern.as_str().into(), lim.into()],
                )?
            }
        };

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(read_contact_row(&r)?);
        }
        Ok(out)
    }

    pub fn get_contact(&self, contact_id: &str) -> Result<Option<ContactRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, address_book_href, contact_uid, resource_href, etag,
                      tier, display_name, email, additional_emails_json, phones_json,
                      organization, title, notes, interaction_count, last_interacted_at,
                      suppressed, raw_vcard
                 FROM contacts
                WHERE id = ?1 LIMIT 1"#,
            &[contact_id.into()],
        )?;
        if let Some(r) = rows.first() {
            return Ok(Some(read_contact_row(r)?));
        }
        Ok(None)
    }

    pub fn delete_contact(&self, contact_id: &str) -> Result<(), StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute("DELETE FROM contacts WHERE id = ?1", &[contact_id.into()])?;
        let _ = db.execute("DELETE FROM contacts_fts WHERE contact_id = ?1", &[contact_id.into()]);
        Ok(())
    }

    pub fn delete_contact_by_href(
        &self,
        account_id: &str,
        resource_href: &str,
    ) -> Result<(), StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let ids = db.query(
            "SELECT id FROM contacts WHERE account_id = ?1 AND resource_href = ?2",
            &[account_id.into(), resource_href.into()],
        )?;
        db.execute(
            "DELETE FROM contacts WHERE account_id = ?1 AND resource_href = ?2",
            &[account_id.into(), resource_href.into()],
        )?;
        for r in ids {
            if let Ok(id) = r.get_text(0) {
                let _ = db.execute("DELETE FROM contacts_fts WHERE contact_id = ?1", &[id.as_str().into()]);
            }
        }
        Ok(())
    }

    pub fn list_address_book_etags(
        &self,
        account_id: &str,
        address_book_href: &str,
    ) -> Result<HashMap<String, Option<String>>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT resource_href, etag FROM contacts WHERE account_id = ?1 AND address_book_href = ?2 AND resource_href IS NOT NULL",
            &[account_id.into(), address_book_href.into()],
        )?;
        let mut map = HashMap::with_capacity(rows.len());
        for r in rows {
            if let Some(href) = r.get_opt_text(0)? {
                map.insert(href, r.get_opt_text(1)?);
            }
        }
        Ok(map)
    }

    /// Record an outgoing email interaction (Outlook-style memory list).
    /// - If the email already exists as a `saved` contact, increments its interaction count & recency.
    /// - Otherwise upserts a `remembered` contact under `collected_book_href` (`"collected"` or CardDAV href).
    /// - When `allow_unsuppress` is `true` (explicit new send), re-enables a previously forgotten address;
    ///   when `false` (historical Sent-folder backfill), respects user suppression!
    /// Returns the resulting `ContactRow` if newly created or updated as a remembered contact.
    pub fn record_contact_interaction(
        &self,
        account_id: &str,
        collected_book_href: &str,
        raw_email: &str,
        raw_display_name: Option<&str>,
        interacted_at_unix: i64,
        allow_unsuppress: bool,
    ) -> Result<Option<ContactRow>, StorageError> {
        let email = raw_email.trim().to_ascii_lowercase();
        if !email.contains('@') || email.len() < 5 || email.len() > 254 {
            return Ok(None);
        }
        let clean_name = raw_display_name
            .map(|s| s.trim().trim_matches('"').to_owned())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(&email));

        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let now = chrono::Utc::now().timestamp();

        // Check if already a saved contact for this account
        let saved_rows = db.query(
            "SELECT id, display_name FROM contacts WHERE account_id = ?1 AND lower(email) = ?2 AND tier = 'saved' AND suppressed = 0 LIMIT 1",
            &[account_id.into(), email.as_str().into()],
        )?;
        if let Some(r) = saved_rows.first() {
            let id = r.get_text(0)?;
            db.execute(
                r#"UPDATE contacts
                      SET interaction_count = interaction_count + 1,
                          last_interacted_at = MAX(last_interacted_at, ?1),
                          updated_at = ?2
                    WHERE id = ?3"#,
                &[interacted_at_unix.into(), now.into(), id.as_str().into()],
            )?;
            return Ok(None);
        }

        // Check if already in remembered contacts
        let existing_rem = db.query(
            r#"SELECT id, address_book_href, contact_uid, resource_href, etag, tier,
                      display_name, email, additional_emails_json, phones_json,
                      organization, title, notes, interaction_count, last_interacted_at,
                      suppressed, raw_vcard
                 FROM contacts
                WHERE account_id = ?1 AND lower(email) = ?2 AND tier = 'remembered'
                LIMIT 1"#,
            &[account_id.into(), email.as_str().into()],
        )?;

        if let Some(r) = existing_rem.first() {
            let mut row = ContactRow {
                id: r.get_text(0)?,
                account_id: account_id.to_owned(),
                address_book_href: r.get_text(1)?,
                contact_uid: r.get_text(2)?,
                resource_href: r.get_opt_text(3)?,
                etag: r.get_opt_text(4)?,
                tier: r.get_text(5)?,
                display_name: r.get_text(6)?,
                email: r.get_text(7)?,
                additional_emails_json: r.get_text(8)?,
                phones_json: r.get_text(9)?,
                organization: r.get_text(10)?,
                title: r.get_text(11)?,
                notes: r.get_text(12)?,
                interaction_count: r.get_i64(13)?,
                last_interacted_at: r.get_i64(14)?,
                suppressed: r.get_i64(15)? != 0,
                raw_vcard: r.get_text(16)?,
            };
            if row.suppressed && !allow_unsuppress {
                return Ok(None);
            }
            if let Some(better_name) = clean_name {
                if row.display_name.is_empty() || row.display_name.eq_ignore_ascii_case(&email) {
                    row.display_name = better_name;
                }
            }
            row.interaction_count += 1;
            row.last_interacted_at = row.last_interacted_at.max(interacted_at_unix);
            row.suppressed = false;
            db.execute(
                r#"UPDATE contacts
                      SET display_name = ?1,
                          interaction_count = ?2,
                          last_interacted_at = ?3,
                          suppressed = 0,
                          updated_at = ?4
                    WHERE id = ?5"#,
                &[
                    row.display_name.as_str().into(),
                    row.interaction_count.into(),
                    row.last_interacted_at.into(),
                    now.into(),
                    row.id.as_str().into(),
                ],
            )?;
            let _ = db.execute("DELETE FROM contacts_fts WHERE contact_id = ?1", &[row.id.as_str().into()]);
            let _ = db.execute(
                "INSERT INTO contacts_fts (contact_id, display_name, email, organization, notes) VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    row.id.as_str().into(),
                    row.display_name.as_str().into(),
                    row.email.as_str().into(),
                    row.organization.as_str().into(),
                    row.notes.as_str().into(),
                ],
            );
            return Ok(Some(row));
        }

        // Brand-new remembered contact
        let uid = format!("mm-mem-{}", deterministic_email_hex(&email));
        let id = format!("{account_id}::{collected_book_href}::{uid}");
        let display = clean_name.unwrap_or_else(|| email.clone());
        let row = ContactRow {
            id: id.clone(),
            account_id: account_id.to_owned(),
            address_book_href: collected_book_href.to_owned(),
            contact_uid: uid.clone(),
            resource_href: None,
            etag: None,
            tier: "remembered".to_owned(),
            display_name: display.clone(),
            email: email.clone(),
            additional_emails_json: "[]".to_owned(),
            phones_json: "[]".to_owned(),
            organization: String::new(),
            title: String::new(),
            notes: String::new(),
            interaction_count: 1,
            last_interacted_at: interacted_at_unix,
            suppressed: false,
            raw_vcard: String::new(),
        };

        db.execute(
            r#"INSERT INTO contacts
                (id, account_id, address_book_href, contact_uid, resource_href, etag, tier,
                 display_name, email, additional_emails_json, phones_json, organization, title,
                 notes, interaction_count, last_interacted_at, suppressed, raw_vcard, updated_at)
               VALUES (?1, ?2, ?3, ?4, NULL, NULL, 'remembered', ?5, ?6, '[]', '[]', '', '', '', 1, ?7, 0, '', ?8)"#,
            &[
                id.as_str().into(),
                account_id.into(),
                collected_book_href.into(),
                uid.as_str().into(),
                display.as_str().into(),
                email.as_str().into(),
                interacted_at_unix.into(),
                now.into(),
            ],
        )?;
        let _ = db.execute(
            "INSERT INTO contacts_fts (contact_id, display_name, email, organization, notes) VALUES (?1, ?2, ?3, '', '')",
            &[id.as_str().into(), display.as_str().into(), email.as_str().into()],
        );
        Ok(Some(row))
    }

    /// Scan the account's Sent folder(s) inside encrypted SQLCipher to populate Outlook-style
    /// Remembered Contacts from outgoing emails only (never learns from unsolicited inbound spam!).
    pub fn backfill_remembered_contacts_from_sent(
        &self,
        account_id: &str,
        account_email: &str,
        collected_book_href: &str,
    ) -> Result<Vec<ContactRow>, StorageError> {
        let sent_rows = {
            let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
            db.query(
                r#"SELECT m.to_json, m.cc_json, m.date_unix
                     FROM messages m
                     INNER JOIN folders f ON f.id = m.folder_id
                    WHERE m.account_id = ?1
                      AND (f.role = 'sent' OR lower(f.imap_name) LIKE '%sent%')
                    ORDER BY m.date_unix DESC
                    LIMIT 2000"#,
                &[account_id.into()],
            )?
        };

        // Aggregate per-recipient counts/latest timestamp in memory first so repeated emails
        // to the same recipient only perform one DB upsert per unique address.
        let mut agg: HashMap<String, (Option<String>, i64, i64)> = HashMap::new();
        let self_lower = account_email.trim().to_ascii_lowercase();

        for row in sent_rows {
            let to_json = row.get_text(0).unwrap_or_default();
            let cc_json = row.get_text(1).unwrap_or_default();
            let date_unix = row.get_i64(2).unwrap_or(0);
            for raw_json in [&to_json, &cc_json] {
                for (name, addr) in parse_recipient_json_entries(raw_json) {
                    let norm = addr.trim().to_ascii_lowercase();
                    if norm.is_empty() || norm == self_lower || !norm.contains('@') {
                        continue;
                    }
                    let entry = agg.entry(norm).or_insert((None, 0, 0));
                    if entry.0.is_none() {
                        if let Some(n) = name.filter(|s| !s.trim().is_empty()) {
                            entry.0 = Some(n);
                        }
                    }
                    entry.1 += 1;
                    entry.2 = entry.2.max(date_unix);
                }
            }
        }

        let mut changed = Vec::new();
        for (email, (name, count, last_ts)) in agg {
            if let Some(mut c) = self.record_contact_interaction(
                account_id,
                collected_book_href,
                &email,
                name.as_deref(),
                last_ts,
                false,
            )? {
                if count > c.interaction_count {
                    let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
                    let _ = db.execute(
                        "UPDATE contacts SET interaction_count = MAX(interaction_count, ?1) WHERE id = ?2",
                        &[count.into(), c.id.as_str().into()],
                    );
                    c.interaction_count = count;
                }
                changed.push(c);
            }
        }
        Ok(changed)
    }

    /// Suppress (forget) a remembered contact so it no longer appears in autocomplete or Sent backfills.
    /// Returns the contact row prior to suppression so the caller can also DELETE it from CardDAV.
    pub fn suppress_remembered_contact(
        &self,
        contact_id: &str,
    ) -> Result<Option<ContactRow>, StorageError> {
        let existing = self.get_contact(contact_id)?;
        let Some(row) = existing else {
            return Ok(None);
        };
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            "UPDATE contacts SET suppressed = 1, resource_href = NULL, etag = NULL, updated_at = ?1 WHERE id = ?2",
            &[now.into(), contact_id.into()],
        )?;
        let _ = db.execute("DELETE FROM contacts_fts WHERE contact_id = ?1", &[contact_id.into()]);
        Ok(Some(row))
    }

    /// Promote a remembered contact to a Saved Contact inside `personal_book_href`.
    pub fn promote_remembered_contact(
        &self,
        contact_id: &str,
        personal_book_href: &str,
    ) -> Result<Option<(ContactRow, Option<String>)>, StorageError> {
        let Some(old) = self.get_contact(contact_id)? else {
            return Ok(None);
        };
        let old_href = old.resource_href.clone();
        let new_uid = format!("mm-contact-{}", uuid::Uuid::new_v4());
        let new_id = format!("{}::{}::{}", old.account_id, personal_book_href, new_uid);
        let promoted = ContactRow {
            id: new_id,
            account_id: old.account_id.clone(),
            address_book_href: personal_book_href.to_owned(),
            contact_uid: new_uid,
            resource_href: None,
            etag: None,
            tier: "saved".to_owned(),
            display_name: old.display_name.clone(),
            email: old.email.clone(),
            additional_emails_json: old.additional_emails_json.clone(),
            phones_json: old.phones_json.clone(),
            organization: old.organization.clone(),
            title: old.title.clone(),
            notes: old.notes.clone(),
            interaction_count: old.interaction_count,
            last_interacted_at: old.last_interacted_at,
            suppressed: false,
            raw_vcard: old.raw_vcard.clone(),
        };
        self.delete_contact(contact_id)?;
        self.upsert_contact(&promoted)?;
        Ok(Some((promoted, old_href)))
    }

    /// Frecency-ranked recipient autocomplete across Saved Contacts, Remembered Contacts,
    /// and Domain Directory entries (deduplicated by lowercase email, Saved preferred over Remembered).
    pub fn autocomplete_contacts(
        &self,
        account_id: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ContactSuggestionRow>, StorageError> {
        let q = query.trim().to_ascii_lowercase();
        let lim = (limit.clamp(1, 30)) as i64;
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;

        let rows = if q.is_empty() {
            db.query(
                r#"SELECT id, display_name, email, tier, organization, interaction_count, last_interacted_at
                     FROM contacts
                    WHERE account_id = ?1 AND suppressed = 0 AND length(trim(email)) > 0
                    ORDER BY (interaction_count * 10 + CASE tier WHEN 'saved' THEN 25 WHEN 'remembered' THEN 10 ELSE 2 END) DESC,
                             last_interacted_at DESC,
                             lower(display_name) ASC
                    LIMIT ?2"#,
                &[account_id.into(), (lim * 2).into()],
            )?
        } else {
            let contains = format!("%{q}%");
            let prefix = format!("{q}%");
            db.query(
                r#"SELECT id, display_name, email, tier, organization, interaction_count, last_interacted_at
                     FROM contacts
                    WHERE account_id = ?1 AND suppressed = 0 AND length(trim(email)) > 0
                      AND (lower(email) LIKE ?2 OR lower(display_name) LIKE ?2 OR lower(organization) LIKE ?2)
                    ORDER BY (CASE WHEN lower(email) LIKE ?3 OR lower(display_name) LIKE ?3 THEN 100 ELSE 0 END
                              + interaction_count * 10
                              + CASE tier WHEN 'saved' THEN 25 WHEN 'remembered' THEN 10 ELSE 2 END) DESC,
                             last_interacted_at DESC,
                             lower(display_name) ASC
                    LIMIT ?4"#,
                &[
                    account_id.into(),
                    contains.as_str().into(),
                    prefix.as_str().into(),
                    (lim * 2).into(),
                ],
            )?
        };

        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for r in rows {
            let email = r.get_text(2)?;
            let norm = email.to_ascii_lowercase();
            if !seen.insert(norm) {
                continue;
            }
            out.push(ContactSuggestionRow {
                contact_id: r.get_text(0)?,
                display_name: r.get_text(1)?,
                email,
                tier: r.get_text(3)?,
                organization: r.get_text(4)?,
                interaction_count: r.get_i64(5)?,
                last_interacted_at: r.get_i64(6)?,
            });
            if out.len() >= lim as usize {
                break;
            }
        }
        Ok(out)
    }

    /// List unsynced remembered contacts (no `resource_href` yet) ready to push to `mailmaster-collected/`.
    pub fn list_unsynced_remembered_contacts(
        &self,
        account_id: &str,
    ) -> Result<Vec<ContactRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, address_book_href, contact_uid, resource_href, etag,
                      tier, display_name, email, additional_emails_json, phones_json,
                      organization, title, notes, interaction_count, last_interacted_at,
                      suppressed, raw_vcard
                 FROM contacts
                WHERE account_id = ?1 AND tier = 'remembered' AND suppressed = 0
                  AND (resource_href IS NULL OR length(trim(resource_href)) = 0)
                ORDER BY interaction_count DESC, last_interacted_at DESC
                LIMIT 250"#,
            &[account_id.into()],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(read_contact_row(&r)?);
        }
        Ok(out)
    }

    /// Update a contact's CardDAV href, address_book_href, and ETag after a successful PUT.
    pub fn mark_contact_synced(
        &self,
        contact_id: &str,
        address_book_href: &str,
        resource_href: &str,
        etag: Option<&str>,
        raw_vcard: &str,
    ) -> Result<(), StorageError> {
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            r#"UPDATE contacts
                  SET address_book_href = ?1,
                      resource_href = ?2,
                      etag = COALESCE(?3, etag),
                      raw_vcard = ?4,
                      updated_at = ?5
                WHERE id = ?6"#,
            &[
                address_book_href.into(),
                resource_href.into(),
                etag.map(|s| s.to_owned()).into(),
                raw_vcard.into(),
                now.into(),
                contact_id.into(),
            ],
        )?;
        Ok(())
    }
}

fn read_contact_row(r: &crate::sqlcipher::SqlRow) -> Result<ContactRow, StorageError> {
    Ok(ContactRow {
        id: r.get_text(0)?,
        account_id: r.get_text(1)?,
        address_book_href: r.get_text(2)?,
        contact_uid: r.get_text(3)?,
        resource_href: r.get_opt_text(4)?,
        etag: r.get_opt_text(5)?,
        tier: r.get_text(6)?,
        display_name: r.get_text(7)?,
        email: r.get_text(8)?,
        additional_emails_json: r.get_text(9)?,
        phones_json: r.get_text(10)?,
        organization: r.get_text(11)?,
        title: r.get_text(12)?,
        notes: r.get_text(13)?,
        interaction_count: r.get_i64(14)?,
        last_interacted_at: r.get_i64(15)?,
        suppressed: r.get_i64(16)? != 0,
        raw_vcard: r.get_text(17)?,
    })
}

fn deterministic_email_hex(email: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(email.trim().to_ascii_lowercase().as_bytes());
    hex::encode(&h.finalize()[..12])
}

fn parse_recipient_json_entries(raw: &str) -> Vec<(Option<String>, String)> {
    let mut out = Vec::new();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return out;
    };
    let Some(arr) = val.as_array() else {
        return out;
    };
    for item in arr {
        if let Some(s) = item.as_str() {
            let (name, addr) = split_name_and_email(s);
            if !addr.is_empty() {
                out.push((name, addr));
            }
        } else if let Some(obj) = item.as_object() {
            let addr = obj
                .get("address")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_owned();
            let name = obj
                .get("display_name")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            if !addr.is_empty() {
                out.push((name, addr));
            }
        }
    }
    out
}

/// Parse `"Jane Doe <jane@example.com>"` or `"jane@example.com"` into `(Option<name>, email)`.
pub fn split_name_and_email(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim();
    if let (Some(lt), Some(gt)) = (trimmed.rfind('<'), trimmed.rfind('>')) {
        if gt > lt {
            let email = trimmed[lt + 1..gt].trim().to_ascii_lowercase();
            let name = trimmed[..lt].trim().trim_matches('"').trim().to_owned();
            return (if name.is_empty() { None } else { Some(name) }, email);
        }
    }
    (None, trimmed.trim_matches(|c| c == '<' || c == '>' || c == '"').to_ascii_lowercase())
}

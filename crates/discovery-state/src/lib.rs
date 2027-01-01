//! Only durable identities live here. A restart always begins with empty live views.
use anyhow::{Context, Result, bail, ensure};
use discovery_core::{Data, Fact, Name};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    path::Path,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub generation: u64,
    pub session: String,
    pub revision: u64,
    pub policy: u64,
}

pub struct Store {
    db: Connection,
    _lock: File,
    pub generation: u64,
}
const SCHEMA: &str = "
CREATE TABLE progress(scope TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE aliases(destination TEXT,source TEXT,original BLOB,alias BLOB,counter INTEGER,
 PRIMARY KEY(destination,source,original), UNIQUE(destination,alias));
CREATE TABLE lifecycle(id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL);
INSERT INTO lifecycle VALUES(1,0);
PRAGMA user_version=2;";

fn legacy_name(s: &str) -> Result<Name> {
    let mut chars = s.bytes().peekable();
    let mut labels = vec![];
    let mut part = vec![];
    while let Some(c) = chars.next() {
        match c {
            b'.' => labels.push(std::mem::take(&mut part)),
            b'\\' => {
                let b = chars.next().context("missing escape")?;
                if b.is_ascii_digit() {
                    let digits = [
                        b,
                        chars.next().context("escape")?,
                        chars.next().context("escape")?,
                    ];
                    part.push(std::str::from_utf8(&digits)?.parse()?);
                } else {
                    part.push(b)
                }
            }
            _ => part.push(c),
        }
    }
    ensure!(part.is_empty(), "relative alias");
    Name::try_from(labels)
}
impl Store {
    pub fn restart(&mut self) -> Result<()> {
        self.generation = self.db.query_row(
            "UPDATE lifecycle SET generation=generation+1 WHERE id=1 RETURNING generation",
            [],
            |r| r.get(0),
        )?;
        Ok(())
    }
    pub fn enroll(path: &Path) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.try_lock()?;
        let mut db = Connection::open(path)?;
        let tx = db.transaction()?;
        tx.execute_batch(SCHEMA)?;
        tx.commit()?;
        Self::open_locked(db, file)
    }
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::options()
            .read(true)
            .write(true)
            .open(path)
            .context("trusted state missing, restore or explicitly enrol")?;
        file.try_lock().context("owner active")?;
        Self::open_locked(
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?,
            file,
        )
    }
    fn open_locked(mut db: Connection, file: File) -> Result<Self> {
        ensure!(
            db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))? == 2,
            "invalid state version"
        );
        db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;")?;
        let tx = db.transaction()?;
        tx.prepare("SELECT scope,value FROM progress")?;
        tx.prepare("SELECT destination,source,original,alias,counter FROM aliases")?;
        let generation = tx.query_row(
            "UPDATE lifecycle SET generation=generation+1 WHERE id=1 RETURNING generation",
            [],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(Self {
            db,
            _lock: file,
            generation,
        })
    }
    pub fn migrate(&mut self, backup: &Path, paths: &[(String, String)]) -> Result<usize> {
        let old = Connection::open_with_flags(backup, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mut q = old.prepare("SELECT source,original,alias,collision FROM identities")?;
        let mut rows = q.query([])?;
        let tx = self.db.transaction()?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            let source: String = row.get(0)?;
            let original = Name::from_wire(&row.get::<_, Vec<u8>>(1)?)?;
            let alias = legacy_name(&row.get::<_, String>(2)?)?;
            let counter: u32 = row.get(3)?;
            ensure!(
                (original.host() || original.instance()) && original.tail(1) == alias.tail(1),
                "incompatible saved name"
            );
            for (from, to) in paths.iter().filter(|(from, _)| *from == source) {
                count += tx.execute(
                    "INSERT INTO aliases VALUES(?1,?2,?3,?4,?5)",
                    params![to, from, original.canonical(), alias.wire(), counter],
                )?;
            }
        }
        tx.commit()?;
        Ok(count)
    }
    pub fn advance(&mut self, key: &str, v: &Revision) -> Result<()> {
        ensure!(
            !v.session.is_empty() && v.session.len() <= 128 && v.revision > 0 && v.generation > 0,
            "invalid revision"
        );
        let tx = self.db.transaction()?;
        let old: Option<String> = tx
            .query_row("SELECT value FROM progress WHERE scope=?1", [key], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(old) = old {
            let prev: Revision = serde_json::from_str(&old)?;
            ensure!(
                v.generation >= prev.generation && v.policy >= prev.policy,
                "generation_rollback"
            );
            if v.generation == prev.generation {
                ensure!(v.session == prev.session, "epoch_conflict");
                ensure!(v.revision > prev.revision, "revision_replay");
            } else {
                ensure!(v.session != prev.session, "epoch_conflict")
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO progress VALUES(?1,?2)",
            params![key, serde_json::to_string(v)?],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn reserve(
        &mut self,
        to: &str,
        from: &str,
        original: &Name,
        occupied: &BTreeSet<Name>,
    ) -> Result<Name> {
        ensure!(original.host() || original.instance(), "unclaimable name");
        let tx = self.db.transaction()?;
        let orig = original.canonical();
        let old:Option<(Vec<u8>,u32)>=tx.query_row("SELECT alias,counter FROM aliases WHERE destination=?1 AND source=?2 AND original=?3",
            params![to,from,orig],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let mut start = 0;
        if let Some((bytes, counter)) = old {
            let name = Name::from_wire(&bytes)?;
            if !occupied.contains(&name) {
                return Ok(name);
            }
            start = counter.checked_add(1).context("alias overflow")?;
        }
        let tail = original.tail(1);
        for n in start..32u32 {
            let mut h = Sha256::new();
            for s in [to, from] {
                h.update(s);
                h.update([0])
            }
            h.update(&orig);
            h.update(n.to_be_bytes());
            let digest: String = h
                .finalize()
                .iter()
                .take(6)
                .map(|b| format!("{b:02x}"))
                .collect();
            let suffix = format!("-{}", &digest[..12]);
            let limit = 63.min(254 - tail.len_wire());
            ensure!(limit > suffix.len(), "insufficient alias space");
            let label = std::str::from_utf8(&original.labels()[0]).unwrap_or("bridge");
            let keep = label.floor_char_boundary((limit - suffix.len()).min(label.len()));
            let name = tail.prepend(format!("{}{suffix}", &label[..keep]).as_bytes())?;
            if occupied.contains(&name) {
                continue;
            }
            let changed = tx.execute(
                "INSERT OR IGNORE INTO aliases VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(destination,source,original) DO UPDATE
                 SET alias=excluded.alias,counter=excluded.counter",
                params![to, from, orig, name.wire(), n],
            )?;
            if changed != 0 {
                tx.commit()?;
                return Ok(name);
            }
        }
        bail!("alias attempts exhausted")
    }
}
#[derive(Default)]
pub struct Names(BTreeMap<(String, Name), Name>);
impl Names {
    pub fn is_alias(&self, n: &Name) -> bool {
        self.0.values().any(|v| v == n)
    }
    pub fn resolve(
        &mut self,
        store: &mut Store,
        to: &str,
        inputs: &BTreeMap<String, Vec<Fact>>,
        local: &BTreeSet<Name>,
    ) -> Result<BTreeMap<String, Vec<Fact>>> {
        let mut owners = BTreeMap::<Name, BTreeSet<String>>::new();
        for (origin, view) in inputs {
            for f in view.iter().filter(|f| f.record.data.kind() != 12) {
                owners
                    .entry(f.record.name.clone())
                    .or_default()
                    .insert(origin.clone());
            }
        }
        let mut taken = local.clone();
        taken.extend(owners.keys().cloned());
        let mut selected = BTreeMap::new();
        for (name, sources) in owners {
            for from in &sources {
                let key = (from.clone(), name.clone());
                if sources.len() > 1 || local.contains(&name) || self.0.contains_key(&key) {
                    let alias = store.reserve(to, from, &name, &taken)?;
                    taken.insert(alias.clone());
                    selected.insert(key, alias);
                }
            }
        }
        self.0 = selected;
        let mut output = BTreeMap::new();
        for (origin, view) in inputs {
            let replace = |n: &mut Name| {
                if let Some(v) = self.0.get(&(origin.clone(), n.clone())) {
                    *n = v.clone()
                }
            };
            for mut f in view.iter().cloned() {
                replace(&mut f.record.name);
                match &mut f.record.data {
                    Data::Ptr(n) | Data::Srv { target: n, .. } => replace(n),
                    _ => {}
                }
                output
                    .entry(origin.clone())
                    .or_insert_with(Vec::new)
                    .push(f);
            }
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restart_replay_and_alias() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "discovery-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir(&dir)?;
        let path = dir.join("state");
        assert!(Store::open(&path).is_err());
        let mut s = Store::enroll(&path)?;
        assert!(Store::open(&path).is_err());
        let v = Revision {
            generation: 1,
            session: "s".into(),
            revision: 4,
            policy: 2,
        };
        s.advance("producer:a", &v)?;
        let n = Name::parse("a.local")?;
        let alias = s.reserve("office", "lan-a", &n, &BTreeSet::new())?;
        drop(s);
        let mut s = Store::open(&path)?;
        assert_eq!(s.generation, 2);
        assert!(s.advance("producer:a", &v).is_err());
        assert_eq!(alias, s.reserve("office", "lan-a", &n, &BTreeSet::new())?);
        assert_ne!(
            alias,
            s.reserve("office", "lan-a", &n, &BTreeSet::from([alias.clone()]))?
        );
        let backup = dir.join("old");
        let db = Connection::open(&backup)?;
        db.execute("CREATE TABLE identities(identity TEXT,source TEXT,original BLOB,alias TEXT,collision INTEGER)",[])?;
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/identity-state.json"))?;
        for row in fixture["identities"].as_array().unwrap() {
            let hex = row[2].as_str().unwrap();
            let original = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>();
            db.execute(
                "INSERT INTO identities VALUES(?,?,?,?,?)",
                params![
                    row[0].as_str(),
                    row[1].as_str(),
                    original,
                    row[3].as_str(),
                    row[4].as_i64()
                ],
            )?;
        }
        assert!(s.migrate(&backup, &[("lan-a".into(), "lab".into())])? > 0);
        drop(s);
        let mut s = Store::open(&path)?;
        assert_eq!(
            s.reserve(
                "lab",
                "lan-a",
                &Name::parse("Sensor.local")?,
                &BTreeSet::new()
            )?,
            Name::parse("db-0bcd4c0c50c6fe0a389b.local.")?
        );
        drop(s);
        drop(db);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}

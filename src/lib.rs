use crc32fast::Hasher;
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Copy, Clone, Debug)]
pub struct KeyDirEntry {
    pub file_id: u64,
    pub value_pos: u64,
    pub value_size: u32,
    pub ts: u64,
}

#[derive(Clone, Debug)]
pub enum SyncStrategy {
    None,
    EveryWrite,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub dir: PathBuf,
    pub max_file_size: u64,
    pub sync: SyncStrategy,
}

impl Config {
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self {
            dir: dir.as_ref().to_path_buf(),
            max_file_size: 64 * 1024 * 1024,
            sync: SyncStrategy::None,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct EntryHeader {
    crc32: u32,
    ts: u64,
    key_len: u32,
    val_len: u32,
}

impl EntryHeader {
    fn size() -> u64 {
        4 + 8 + 4 + 4
    }
}

pub struct Db {
    cfg: Config,
    keydir: HashMap<Vec<u8>, KeyDirEntry>,
    readers: HashMap<u64, File>,
    active_writer: BufWriter<File>,
    active_id: u64,
    lock_file: File,
}

fn data_file_name(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{id:08}.data"))
}

fn lock_file_path(dir: &Path) -> PathBuf {
    dir.join("bitcask.write.lock")
}

fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

impl Db {
    pub fn open(cfg: Config) -> io::Result<Self> {
        fs::create_dir_all(&cfg.dir)?;
        // single-writer lock (coarse, demo only)
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(lock_file_path(&cfg.dir))?;

        // enumerate data files
        let mut ids = vec![];
        for entry in fs::read_dir(&cfg.dir)? {
            let entry = entry?;
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                if name.ends_with(".data") && name.len() == 13 {
                    if let Ok(id) = name[..8].parse::<u64>() {
                        ids.push(id);
                    }
                }
            }
        }
        ids.sort_unstable();

        let (active_id, mut readers) = if ids.is_empty() {
            let id = 1u64;
            let p = data_file_name(&cfg.dir, id);
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .read(true)
                .open(p)?;
            (id, HashMap::new())
        } else {
            let mut map = HashMap::new();
            for &id in &ids {
                let f = OpenOptions::new()
                    .read(true)
                    .open(data_file_name(&cfg.dir, id))?;
                map.insert(id, f);
            }
            (*ids.last().unwrap(), map)
        };

        // open active writer
        let active_path = data_file_name(&cfg.dir, active_id);
        let active_file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&active_path)?;
        let mut active_writer = BufWriter::new(active_file);

        // rebuild keydir by scanning data files (simple full scan)
        let mut keydir = HashMap::new();
        for &id in &ids {
            let path = data_file_name(&cfg.dir, id);
            Self::scan_file_into_keydir(&path, id, &mut keydir)?;
        }
        // scan active last, possibly truncating partial tail
        {
            let path = data_file_name(&cfg.dir, active_id);
            Self::scan_and_recover_tail(&path, active_id, &mut keydir, &mut active_writer)?;
        }

        Ok(Self {
            cfg,
            keydir,
            readers,
            active_writer,
            active_id,
            lock_file,
        })
    }

    fn scan_file_into_keydir(
        path: &Path,
        file_id: u64,
        keydir: &mut HashMap<Vec<u8>, KeyDirEntry>,
    ) -> io::Result<()> {
        let mut f = BufReader::new(OpenOptions::new().read(true).open(path)?);
        let mut pos = 0u64;
        loop {
            let mut hdr_buf = [0u8; 20];
            match f.read_exact(&mut hdr_buf) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
            let crc32 = u32::from_le_bytes(hdr_buf[0..4].try_into().unwrap());
            let ts = u64::from_le_bytes(hdr_buf[4..12].try_into().unwrap());
            let klen = u32::from_le_bytes(hdr_buf[12..16].try_into().unwrap()) as usize;
            let vlen = u32::from_le_bytes(hdr_buf[16..20].try_into().unwrap()) as usize;

            let mut key = vec![0u8; klen];
            f.read_exact(&mut key)?;
            let mut val = vec![0u8; vlen];
            f.read_exact(&mut val)?;

            // verify crc
            let mut hasher = Hasher::new();
            hasher.update(&ts.to_le_bytes());
            hasher.update(&(klen as u32).to_le_bytes());
            hasher.update(&(vlen as u32).to_le_bytes());
            hasher.update(&key);
            hasher.update(&val);
            let calc = hasher.finalize();
            if calc != crc32 {
                // stop scan on CRC mismatch (old file considered immutable; treat as corruption end)
                break;
            }

            // tombstone = zero-length value
            if vlen == 0 {
                keydir.remove(&key);
            } else {
                let value_pos = pos + EntryHeader::size() + klen as u64;
                keydir.insert(
                    key,
                    KeyDirEntry {
                        file_id,
                        value_pos,
                        value_size: vlen as u32,
                        ts,
                    },
                );
            }

            pos += EntryHeader::size() + klen as u64 + vlen as u64;
        }
        Ok(())
    }

    fn scan_and_recover_tail(
        path: &Path,
        file_id: u64,
        keydir: &mut HashMap<Vec<u8>, KeyDirEntry>,
        writer: &mut BufWriter<File>,
    ) -> io::Result<()> {
        // Read sequentially; if we hit EOF mid-record or CRC mismatch, truncate and stop.
        let mut f = OpenOptions::new().read(true).open(path)?;
        let mut pos = 0u64;
        loop {
            let mut hdr_buf = [0u8; 20];
            if let Err(e) = f.read_exact(&mut hdr_buf) {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    break; // clean end
                } else {
                    return Err(e);
                }
            }
            let crc32 = u32::from_le_bytes(hdr_buf[0..4].try_into().unwrap());
            let ts = u64::from_le_bytes(hdr_buf[4..12].try_into().unwrap());
            let klen = u32::from_le_bytes(hdr_buf[12..16].try_into().unwrap()) as usize;
            let vlen = u32::from_le_bytes(hdr_buf[16..20].try_into().unwrap()) as usize;

            let mut key = vec![0u8; klen];
            if let Err(e) = f.read_exact(&mut key) {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    // truncate partial header/key
                    Self::truncate_at(path, pos)?;
                    break;
                } else {
                    return Err(e);
                }
            }
            let mut val = vec![0u8; vlen];
            if let Err(e) = f.read_exact(&mut val) {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    // truncate partial value
                    Self::truncate_at(path, pos)?;
                    break;
                } else {
                    return Err(e);
                }
            }

            let mut hasher = Hasher::new();
            hasher.update(&ts.to_le_bytes());
            hasher.update(&(klen as u32).to_le_bytes());
            hasher.update(&(vlen as u32).to_le_bytes());
            hasher.update(&key);
            hasher.update(&val);
            let calc = hasher.finalize();
            if calc != crc32 {
                // truncate from this pos
                Self::truncate_at(path, pos)?;
                break;
            }

            if vlen == 0 {
                keydir.remove(&key);
            } else {
                let value_pos = pos + EntryHeader::size() + klen as u64;
                keydir.insert(
                    key,
                    KeyDirEntry {
                        file_id,
                        value_pos,
                        value_size: vlen as u32,
                        ts,
                    },
                );
            }

            pos += EntryHeader::size() + klen as u64 + vlen as u64;
        }

        // seek writer to end-of-file
        let end = fs::metadata(path)?.len();
        writer.get_mut().seek(SeekFrom::Start(end))?;
        Ok(())
    }

    fn truncate_at(path: &Path, len: u64) -> io::Result<()> {
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(len)
    }

    fn append_record(&mut self, key: &[u8], value: &[u8], ts: u64) -> io::Result<()> {
        self.maybe_rotate()?;

        let mut hasher = Hasher::new();
        hasher.update(&ts.to_le_bytes());
        hasher.update(&(key.len() as u32).to_le_bytes());
        hasher.update(&(value.len() as u32).to_le_bytes());
        hasher.update(key);
        hasher.update(value);
        let crc = hasher.finalize();

        let pos = self.active_writer.get_ref().metadata()?.len();

        self.active_writer.write_all(&crc.to_le_bytes())?;
        self.active_writer.write_all(&ts.to_le_bytes())?;
        self.active_writer
            .write_all(&(key.len() as u32).to_le_bytes())?;
        self.active_writer
            .write_all(&(value.len() as u32).to_le_bytes())?;
        self.active_writer.write_all(key)?;
        self.active_writer.write_all(value)?;

        match self.cfg.sync {
            SyncStrategy::EveryWrite => {
                self.active_writer.flush()?;
                self.active_writer.get_ref().sync_all()?;
            }
            SyncStrategy::None => {
                // rely on OS buffering; optionally flush periodically
                self.active_writer.flush()?;
            }
        }

        if value.is_empty() {
            self.keydir.remove(key);
        } else {
            self.keydir.insert(
                key.to_vec(),
                KeyDirEntry {
                    file_id: self.active_id,
                    value_pos: pos + EntryHeader::size() + key.len() as u64,
                    value_size: value.len() as u32,
                    ts,
                },
            );
        }

        Ok(())
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> io::Result<()> {
        let ts = now_ts();
        self.append_record(key, value, ts)
    }

    pub fn delete(&mut self, key: &[u8]) -> io::Result<()> {
        let ts = now_ts();
        self.append_record(key, &[], ts)
    }

    pub fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let Some(idx) = self.keydir.get(key) else {
            return Ok(None);
        };
        let f = if idx.file_id == self.active_id {
            // duplicate handle via try_clone for reading
            self.active_writer.get_ref().try_clone()?
        } else {
            self.readers
                .get(&idx.file_id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file handle missing"))?
                .try_clone()?
        };
        let mut r = BufReader::new(f);
        r.seek(SeekFrom::Start(idx.value_pos))?;
        let mut buf = vec![0u8; idx.value_size as usize];
        r.read_exact(&mut buf)?;
        Ok(Some(buf))
    }

    fn maybe_rotate(&mut self) -> io::Result<()> {
        let len = self.active_writer.get_ref().metadata()?.len();
        if len >= self.cfg.max_file_size {
            // promote current active to immutable
            let old_id = self.active_id;
            let old_file = self.active_writer.get_ref().try_clone()?;
            self.readers.insert(old_id, old_file);

            // open new active
            self.active_id += 1;
            let p = data_file_name(&self.cfg.dir, self.active_id);
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .read(true)
                .open(p)?;
            self.active_writer = BufWriter::new(f);
        }
        Ok(())
    }

    pub fn merge(&mut self) -> io::Result<()> {
        // naive merge: rewrite latest live values from immutable files into a new file
        // We’ll write into a new file id (active_id + 1), then swap if desired.
        self.active_writer.flush()?;
        let new_id = self.active_id + 1;
        let new_path = data_file_name(&self.cfg.dir, new_id);
        let mut out = BufWriter::new(
            OpenOptions::new()
                .create(true)
                .append(true)
                .read(true)
                .open(&new_path)?,
        );

        // write only entries whose latest location is in any immutable file
        // iterate over current keydir
        for (k, v) in self.keydir.clone() {
            if v.file_id == self.active_id {
                // skip: already latest in active file
                continue;
            }
            // read the value bytes from the source file/pos
            let src_file = if v.file_id == self.active_id {
                self.active_writer.get_ref().try_clone()?
            } else {
                self.readers
                    .get(&v.file_id)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "merge source missing"))?
                    .try_clone()?
            };
            let mut r = BufReader::new(src_file);
            r.seek(SeekFrom::Start(v.value_pos))?;
            let mut val = vec![0u8; v.value_size as usize];
            r.read_exact(&mut val)?;

            // append to new file
            let ts = v.ts;
            let mut hasher = Hasher::new();
            hasher.update(&ts.to_le_bytes());
            hasher.update(&(k.len() as u32).to_le_bytes());
            hasher.update(&(val.len() as u32).to_le_bytes());
            hasher.update(&k);
            hasher.update(&val);
            let crc = hasher.finalize();

            let pos = out.get_ref().metadata()?.len();
            out.write_all(&crc.to_le_bytes())?;
            out.write_all(&ts.to_le_bytes())?;
            out.write_all(&(k.len() as u32).to_le_bytes())?;
            out.write_all(&(val.len() as u32).to_le_bytes())?;
            out.write_all(&k)?;
            out.write_all(&val)?;
            out.flush()?;

            // update keydir to the new file location
            self.keydir.insert(
                k.clone(),
                KeyDirEntry {
                    file_id: new_id,
                    value_pos: pos + EntryHeader::size() + k.len() as u64,
                    value_size: val.len() as u32,
                    ts,
                },
            );
        }

        out.flush()?;
        out.get_ref().sync_all()?;

        // delete old immutable files and replace readers map
        let old_ids: Vec<u64> = self
            .readers
            .keys()
            .copied()
            .filter(|id| *id != self.active_id)
            .collect();
        for id in old_ids {
            let p = data_file_name(&self.cfg.dir, id);
            let _ = fs::remove_file(p);
            self.readers.remove(&id);
        }

        // make the new file immutable and keep current active
        let f = OpenOptions::new().read(true).open(&new_path)?;
        self.readers.insert(new_id, f);
        Ok(())
    }

    pub fn sync(&mut self) -> io::Result<()> {
        self.active_writer.flush()?;
        self.active_writer.get_ref().sync_all()
    }
}

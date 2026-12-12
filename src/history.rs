use super::*;
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
pub const EVENTS: &str = "events/events.jsonl";
pub const INCIDENTS: &str = "incidents/history.jsonl";
pub fn read(p: &Path, ttl: u64, mut visit: impl FnMut(Value)) {
    let cutoff = now().saturating_sub(ttl);
    for path in [p.with_extension("old"), p.to_owned()] {
        if let Ok(f) = fs::File::open(path) {
            let mut r = BufReader::new(f);
            let mut line = vec![];
            loop {
                line.clear();
                use std::io::Read;
                let Ok(n) = Read::by_ref(&mut r)
                    .take(131072)
                    .read_until(b'\n', &mut line)
                else {
                    break;
                };
                if n == 0 {
                    break;
                }
                if let Ok(v) = serde_json::from_slice::<Value>(&line) {
                    if v["timestamp"].as_u64().is_some_and(|t| t >= cutoff) {
                        visit(v)
                    }
                }
            }
        }
    }
}
pub fn append<T: Serialize>(
    p: &Path,
    rows: &[T],
    bytes: u64,
    ttl: u64,
    critical: bool,
) -> Result<()> {
    fs::create_dir_all(p.parent().unwrap())?;
    for path in [p.with_extension("old"), p.to_owned()] {
        if let Ok(meta) = path.metadata() {
            if meta.modified()?.elapsed().unwrap_or_default().as_secs() > ttl
                || meta.len() > bytes / 2
            {
                fs::remove_file(path)?
            }
        }
    }
    if rows.is_empty() {
        return Ok(());
    }
    let mut file = fs::OpenOptions::new().append(true).create(true).open(p)?;
    let mut size = file.metadata()?.len();
    if size > 0 {
        use std::os::unix::fs::FileExt;
        let mut byte = [0];
        fs::File::open(p)?.read_at(&mut byte, size - 1)?;
        if byte[0] != 10 {
            file.write_all(b"\n")?;
            size += 1;
        }
    }
    for row in rows {
        let mut buf = serde_json::to_vec(row)?;
        buf.push(10);
        ensure!(buf.len() as u64 <= bytes / 2, "history row exceeds quota");
        if size + buf.len() as u64 > bytes / 2 {
            file.sync_data()?;
            fs::rename(p, p.with_extension("old"))?;
            file = fs::File::create(p)?;
            size = 0
        }
        file.write_all(&buf)?;
        size += buf.len() as u64
    }
    if critical {
        file.sync_data()?
    }
    Ok(())
}

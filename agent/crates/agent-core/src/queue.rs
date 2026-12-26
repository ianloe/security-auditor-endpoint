use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rand::RngExt;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum QueueError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("payload exceeds maximum queue capacity")]
    ItemTooLarge,
}

/// Disk-backed bounded FIFO queue for compressed signed reports.
/// Ensures offline resilience without unbounded disk growth.
pub struct OfflineQueue {
    dir: PathBuf,
    max_bytes: u64,
    max_items: usize,
}

impl OfflineQueue {
    pub fn new(dir: impl AsRef<Path>, max_bytes: u64, max_items: usize) -> Result<Self, QueueError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            max_bytes,
            max_items,
        })
    }

    pub fn enqueue(&self, id: &str, bytes: &[u8]) -> Result<(), QueueError> {
        if bytes.len() as u64 > self.max_bytes {
            return Err(QueueError::ItemTooLarge);
        }

        let mut entries = self.sorted_entries()?;
        let mut total_bytes: u64 = entries.iter().map(|(_, sz)| *sz).sum();

        while !entries.is_empty()
            && (entries.len() >= self.max_items || total_bytes + bytes.len() as u64 > self.max_bytes)
        {
            let (oldest, sz) = entries.remove(0);
            let _ = fs::remove_file(oldest);
            total_bytes = total_bytes.saturating_sub(sz);
        }

        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let safe_id: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let filename = format!("{ts:024}_{safe_id}.zst");
        let tmp_path = self.dir.join(format!(".{filename}.tmp"));
        let final_path = self.dir.join(filename);
        fs::write(&tmp_path, bytes)?;
        fs::rename(tmp_path, final_path)?;
        Ok(())
    }

    pub fn peek_oldest(&self) -> Result<Option<(PathBuf, Vec<u8>)>, QueueError> {
        let entries = self.sorted_entries()?;
        if let Some((path, _)) = entries.into_iter().next() {
            let data = fs::read(&path)?;
            Ok(Some((path, data)))
        } else {
            Ok(None)
        }
    }

    pub fn remove(&self, path: &Path) -> Result<(), QueueError> {
        if path.starts_with(&self.dir) && path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    pub fn len(&self) -> Result<usize, QueueError> {
        Ok(self.sorted_entries()?.len())
    }

    pub fn is_empty(&self) -> Result<bool, QueueError> {
        Ok(self.len()? == 0)
    }

    pub fn total_bytes(&self) -> Result<u64, QueueError> {
        Ok(self.sorted_entries()?.iter().map(|(_, s)| *s).sum())
    }

    fn sorted_entries(&self) -> Result<Vec<(PathBuf, u64)>, QueueError> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("zst") {
                let meta = entry.metadata()?;
                out.push((path, meta.len()));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }
}

/// Compute jittered exponential backoff duration.
pub fn jittered_backoff(attempt: u32, base_secs: u64, max_secs: u64) -> Duration {
    let exp = base_secs.saturating_mul(1u64.checked_shl(attempt.min(10)).unwrap_or(u64::MAX));
    let capped = exp.min(max_secs).max(base_secs);
    let mut rng = rand::rng();
    let jitter_ms = rng.random_range(0..=(capped * 250).max(1));
    Duration::from_secs(capped) + Duration::from_millis(jitter_ms)
}

//! A SHRINCS signer that manages its state counter as the specification's
//! "On Managing State" section requires.
//!
//! Reusing a stateful (WOTS+C) leaf for two messages lets anyone forge
//! signatures, so the rules are strict:
//!
//! * the counter only goes up, and is written to disk (and `fsync`ed)
//!   **before** a stateful signature is returned;
//! * using the last stateful leaf first records *exhaustion* on disk; after
//!   that every signature is stateless;
//! * if the state is missing, unreadable, or inconsistent, the signer
//!   **refuses stateful signing** and signs statelessly (still valid, larger);
//! * a state file cannot be reset: [`Signer::create`] refuses to overwrite one;
//! * a state file is bound to one public key, and a lock file prevents two
//!   signers from using it at the same time.
//!
//! A second, append-only file (`<state>.log`) records every state written. On
//! open, a state file that is *behind* that log — a restored backup, the usual
//! accident — is treated as untrusted and only stateless signatures are made.
//! It catches that case, not the others: copying the whole folder (state and
//! log together) to another machine, or restoring both, still escapes it. Real
//! protection needs storage that cannot be rolled back (a counter in hardware).
//! **Experimental, not audited.**

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::shrincs::{
    self, FXMSS_INDEX_BITS, FXMSS_SHAPE_BALANCED, FXMSS_SHAPE_UNBALANCED, PUBKEY_SIZE, SECKEY_SIZE,
};

const MAGIC: &str = "shorproof-shrincs-state v1";

/// What the signer will do for the next signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Next stateful signature uses this counter.
    Next(u64),
    /// Every stateful leaf has been used: stateless from now on.
    Exhausted,
    /// No trustworthy state (missing, corrupted, out of range): stateless only.
    Unavailable,
}

#[derive(Debug)]
pub enum SignerError {
    Io(io::Error),
    /// Another signer holds the lock file (or a crashed one left it behind:
    /// remove it by hand only after making sure no signer is running).
    Locked(PathBuf),
    /// [`Signer::create`] found an existing state file and will not reset it.
    StateExists(PathBuf),
    /// The state file belongs to another public key.
    WrongKey,
    /// The secret key itself is malformed.
    Shrincs(shrincs::Error),
}

impl From<io::Error> for SignerError {
    fn from(e: io::Error) -> Self {
        SignerError::Io(e)
    }
}

/// Last usable stateful counter for a tree structure, or `None` if the
/// structure is invalid. Unbalanced depth `d`: counters `0..=d`. Balanced
/// depth `d`: counters `0..2^d` (capped by the 64-bit leaf index).
pub fn last_counter(structure: [u8; 2]) -> Option<u64> {
    let [shape, depth] = structure;
    match shape {
        FXMSS_SHAPE_UNBALANCED if depth >= 1 => Some(depth as u64),
        FXMSS_SHAPE_BALANCED if (1..=shrincs::BXMSS_MAX_DEPTH).contains(&depth) => {
            Some(if depth as u32 >= FXMSS_INDEX_BITS {
                u64::MAX
            } else {
                (1u64 << depth) - 1
            })
        }
        _ => None,
    }
}

/// Holds the lock for as long as it lives.
struct Lock(PathBuf);

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub struct Signer {
    sk: [u8; SECKEY_SIZE],
    pk: [u8; PUBKEY_SIZE],
    last: u64,
    path: PathBuf,
    state: State,
    _lock: Lock,
}

impl Drop for Signer {
    fn drop(&mut self) {
        use p521::elliptic_curve::zeroize::Zeroize;
        self.sk.zeroize();
    }
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn private_options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn render(pk: &[u8; PUBKEY_SIZE], state: State) -> String {
    let s = match state {
        State::Next(n) => format!("next {n}"),
        State::Exhausted => "exhausted".to_string(),
        State::Unavailable => unreachable!("never written"),
    };
    let pk_hex: String = pk.iter().map(|b| format!("{b:02x}")).collect();
    format!("{MAGIC}\npubkey {pk_hex}\n{s}\n")
}

fn parse(text: &str, pk: &[u8; PUBKEY_SIZE], last: u64) -> Result<State, SignerError> {
    let mut lines = text.lines();
    if lines.next() != Some(MAGIC) {
        return Ok(State::Unavailable);
    }
    let pk_hex: String = pk.iter().map(|b| format!("{b:02x}")).collect();
    match lines.next().and_then(|l| l.strip_prefix("pubkey ")) {
        Some(h) if h == pk_hex => {}
        Some(h) if h.len() == pk_hex.len() => return Err(SignerError::WrongKey),
        _ => return Ok(State::Unavailable),
    }
    let state = match lines.next() {
        Some("exhausted") => State::Exhausted,
        Some(l) => match l.strip_prefix("next ").and_then(|n| n.parse::<u64>().ok()) {
            Some(n) if n <= last => State::Next(n),
            _ => State::Unavailable,
        },
        None => State::Unavailable,
    };
    if lines.next().is_some() {
        return Ok(State::Unavailable);
    }
    Ok(state)
}

/// Whether the state file is behind the append-only log: a restored backup,
/// which must not sign statefully again. `Exhausted` in the log also means the
/// state file went backwards. A missing or unreadable log trusts the state file
/// (it was written by a version that kept none).
fn behind_the_log(path: &Path, state: State) -> bool {
    let Ok(log) = fs::read_to_string(sibling(path, ".log")) else {
        return false;
    };
    let mut seen_exhausted = false;
    let mut highest = 0u64;
    for line in log.lines() {
        match line.trim() {
            "exhausted" => seen_exhausted = true,
            l => {
                if let Some(n) = l.strip_prefix("next ").and_then(|n| n.parse::<u64>().ok()) {
                    highest = highest.max(n);
                }
            }
        }
    }
    match state {
        // Exhaustion is terminal: any "next" after it in the log is a rollback.
        State::Next(n) => seen_exhausted || n < highest,
        State::Exhausted | State::Unavailable => false,
    }
}

impl Signer {
    fn lock(path: &Path) -> Result<Lock, SignerError> {
        let lock = sibling(path, ".lock");
        match private_options().create_new(true).open(&lock) {
            Ok(_) => Ok(Lock(lock)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(SignerError::Locked(lock)),
            Err(e) => Err(e.into()),
        }
    }

    fn key_info(sk: &[u8; SECKEY_SIZE]) -> Result<([u8; PUBKEY_SIZE], u64), SignerError> {
        let last = last_counter([sk[64], sk[65]])
            .ok_or(SignerError::Shrincs(shrincs::Error::InvalidFxmssStructure))?;
        Ok((shrincs::pubkey_from_seckey(sk), last))
    }

    /// Starts the state of a **freshly generated** key at counter 0. Refuses
    /// if a state file already exists (that would be a reset).
    pub fn create(sk: [u8; SECKEY_SIZE], path: impl Into<PathBuf>) -> Result<Self, SignerError> {
        let path = path.into();
        let (pk, last) = Self::key_info(&sk)?;
        let lock = Self::lock(&path)?;
        let mut f = match private_options().create_new(true).open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(SignerError::StateExists(path));
            }
            Err(e) => return Err(e.into()),
        };
        f.write_all(render(&pk, State::Next(0)).as_bytes())?;
        f.sync_all()?;
        // The append-only log starts with the same state.
        let log = sibling(&path, ".log");
        let mut l = private_options().create_new(true).open(&log)?;
        l.write_all(b"next 0\n")?;
        l.sync_all()?;
        sync_dir(&path)?;
        Ok(Signer {
            sk,
            pk,
            last,
            path,
            state: State::Next(0),
            _lock: lock,
        })
    }

    /// Opens an existing key's state. A missing or damaged state file is not
    /// an error: the signer then only signs statelessly ([`State::Unavailable`]).
    pub fn open(sk: [u8; SECKEY_SIZE], path: impl Into<PathBuf>) -> Result<Self, SignerError> {
        let path = path.into();
        let (pk, last) = Self::key_info(&sk)?;
        let lock = Self::lock(&path)?;
        let state = match fs::read_to_string(&path) {
            Ok(text) => {
                let state = parse(&text, &pk, last)?;
                if behind_the_log(&path, state) {
                    State::Unavailable
                } else {
                    state
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                ) =>
            {
                State::Unavailable
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Signer {
            sk,
            pk,
            last,
            path,
            state,
            _lock: lock,
        })
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn pubkey(&self) -> [u8; PUBKEY_SIZE] {
        self.pk
    }

    /// Durably replaces the state file (temp file, fsync, rename, fsync dir).
    fn persist(&self, state: State) -> io::Result<()> {
        let tmp = sibling(&self.path, ".tmp");
        let mut f = private_options().create(true).truncate(true).open(&tmp)?;
        f.write_all(render(&self.pk, state).as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &self.path)?;
        self.append_log(state)?;
        sync_dir(&self.path)
    }

    /// Appends the state just written to `<state>.log` (best effort: a failure
    /// here only weakens the rollback check, it never blocks signing).
    fn append_log(&self, state: State) -> io::Result<()> {
        let line = match state {
            State::Next(n) => format!("next {n}\n"),
            State::Exhausted => "exhausted\n".to_string(),
            State::Unavailable => return Ok(()),
        };
        let mut f = private_options()
            .append(true)
            .create(true)
            .open(sibling(&self.path, ".log"))?;
        f.write_all(line.as_bytes())?;
        f.sync_all()
    }

    /// Signs `message` (with SHRINCS context `ctx`). Uses the next stateful
    /// leaf if the state allows it, after recording the new state on disk;
    /// otherwise signs statelessly. If the disk write fails, nothing is signed.
    pub fn sign(&mut self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, SignerError> {
        let counter = match self.state {
            State::Next(n) => {
                let next = if n < self.last {
                    State::Next(n + 1)
                } else {
                    State::Exhausted
                };
                self.persist(next)?;
                self.state = next;
                Some(n)
            }
            State::Exhausted | State::Unavailable => None,
        };
        shrincs::sign(message, ctx, &self.sk, counter, None).map_err(SignerError::Shrincs)
    }
}

use std::io;
use std::marker::PhantomData;

/// Temporarily sets the calling thread's CPU mask on Linux. Any workers that thread spawns inherit the mask. The
/// guard must stay on the thread that created it.
///
/// Dropping the guard attempts to restore the saved mask, even during unwinding. The guard logs a warning if it
/// cannot confirm an exact restore. On other platforms the guard has no effect.
pub struct Widened {
    #[cfg(target_os = "linux")]
    saved: libc::cpu_set_t,
    _thread: PhantomData<*const ()>,
}

#[cfg(target_os = "linux")]
impl Widened {
    /// Requests exactly `cores`. Linux can silently drop CPUs outside the permitted set, so a successful system
    /// call still requires a read-back. If that check fails, the guard attempts to restore the saved mask.
    pub fn new(cores: &[usize]) -> io::Result<Self> {
        let saved = get()?;
        let wanted = set_of(cores)?;
        put(&wanted)?;
        let guard = Self {
            saved,
            _thread: PhantomData,
        };
        let granted = get()?;
        // SAFETY: `get` and `set_of` each return a fully initialized CPU mask.
        if !unsafe { libc::CPU_EQUAL(&granted, &wanted) } {
            return Err(io::Error::other(format!(
                "the system narrowed the core set {cores:?} to {:?}",
                cpus(&granted)
            )));
        }
        Ok(guard)
    }
}

#[cfg(not(target_os = "linux"))]
impl Widened {
    pub fn new(_cores: &[usize]) -> io::Result<Self> {
        Ok(Self { _thread: PhantomData })
    }
}

#[cfg(target_os = "linux")]
impl Drop for Widened {
    fn drop(&mut self) {
        let restored = put(&self.saved).and_then(|()| get());
        match restored {
            // SAFETY: Both masks came from successful calls to `get`.
            Ok(mask) if unsafe { libc::CPU_EQUAL(&mask, &self.saved) } => {}
            Ok(mask) => tracing::warn!(
                expected = ?cpus(&self.saved),
                restored = ?cpus(&mask),
                "the system altered the restored CPU mask"
            ),
            Err(error) => tracing::warn!(%error, expected = ?cpus(&self.saved), "the CPU mask was not restored"),
        }
    }
}

#[cfg(target_os = "linux")]
fn empty() -> libc::cpu_set_t {
    // SAFETY: An all-zero `cpu_set_t` represents an empty mask.
    unsafe { std::mem::zeroed() }
}

#[cfg(target_os = "linux")]
fn set_of(cores: &[usize]) -> io::Result<libc::cpu_set_t> {
    let mut set = empty();
    for &core in cores {
        if core >= libc::CPU_SETSIZE as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("core {core} is out of range"),
            ));
        }
        // SAFETY: The bounds check above keeps the bit index inside `set`.
        unsafe { libc::CPU_SET(core, &mut set) };
    }
    Ok(set)
}

#[cfg(target_os = "linux")]
fn get() -> io::Result<libc::cpu_set_t> {
    let mut set = empty();
    // SAFETY: `set` has room for the specified byte count. PID 0 selects the calling thread.
    let rc = unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) };
    if rc == 0 {
        Ok(set)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn put(set: &libc::cpu_set_t) -> io::Result<()> {
    // SAFETY: `set` is readable for the specified byte count. PID 0 selects the calling thread.
    let rc = unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), set) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn cpus(set: &libc::cpu_set_t) -> Vec<usize> {
    // SAFETY: The range contains only valid bit indices for this initialized mask.
    (0..libc::CPU_SETSIZE as usize)
        .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, set) })
        .collect()
}

/// Returns the CPU IDs in the calling thread's current affinity mask.
#[cfg(target_os = "linux")]
pub fn current_cores() -> io::Result<Vec<usize>> {
    get().map(|set| cpus(&set))
}

/// Returns [`io::ErrorKind::Unsupported`] on platforms without Linux affinity masks.
#[cfg(not(target_os = "linux"))]
pub fn current_cores() -> io::Result<Vec<usize>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "CPU masks are read on Linux only",
    ))
}

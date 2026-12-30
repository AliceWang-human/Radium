//! Private, unprivileged helper from the *old* signed bundle. The only
//! arguments are the receipt nonce and the parent whose exit we wait for.
#![cfg(target_os = "macos")]

#[path = "../install/transaction.rs"]
mod transaction;

use std::{
    env, io,
    os::unix::fs::MetadataExt,
    process::{Child, ExitCode},
    thread,
    time::{Duration, Instant},
};
use transaction::{
    Transaction, installed, relaunch, slot,
    verify::{SWAP, require},
};

const START_TIMEOUT: Duration = Duration::from_secs(60);

fn main() -> ExitCode {
    if run().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run() -> io::Result<()> {
    installed(SWAP)?;
    let mut args = env::args().skip(1);
    let tx = Transaction::read(slot())?;
    require(args.next().as_ref() == Some(&tx.receipt.token))?;
    let parent: libc::pid_t = args
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or(io::ErrorKind::InvalidData)?;
    require(parent > 1 && args.next().is_none())?;
    // Only accept an inherited lock on this exact private receipt.
    let mut input = std::mem::MaybeUninit::<libc::stat>::uninit();
    require(unsafe { libc::fstat(0, input.as_mut_ptr()) } == 0)?;
    // SAFETY: successful fstat above initialized the entire struct.
    let input = unsafe { input.assume_init() };
    let receipt = tx.file.metadata()?;
    require(
        input.st_ino == receipt.ino()
            && input.st_dev as u64 == receipt.dev()
            && unsafe { libc::flock(0, libc::LOCK_EX | libc::LOCK_NB) } == 0,
    )?;
    let start = Instant::now();
    while unsafe { libc::getppid() } == parent {
        require(start.elapsed() < START_TIMEOUT)?;
        thread::sleep(Duration::from_millis(50));
    }
    require(unsafe { libc::getppid() } == 1)?;
    // Verify the seals and identities once more after the old process exits.
    if tx.verify(false).is_ok()
        && exchange(&tx).is_ok()
        && let Ok(mut trial) = relaunch(Some(&tx.receipt.token))
        && healthy(&tx, &mut trial, START_TIMEOUT)?
    {
        return tx.finish(true);
    }
    // A failed exchange never requires a blind second exchange. Determine
    // the actual order and only ever relaunch the verified original bundle.
    tx.restore()?;
    let _old = relaunch(None)?;
    Ok(())
}

fn exchange(tx: &Transaction) -> io::Result<()> {
    #[cfg(feature = "qa-updater")]
    if option_env!("BARIUM_QA_FAIL_SWAP") == Some("1") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    tx.exchange(false)
}

fn healthy(tx: &Transaction, trial: &mut Child, timeout: Duration) -> io::Result<bool> {
    let start = Instant::now();
    loop {
        match trial.try_wait() {
            Ok(Some(_)) => return Ok(false),
            Ok(None) if tx.acknowledged(Some(trial.id())) => return Ok(true),
            Ok(None) if start.elapsed() < timeout => thread::sleep(Duration::from_millis(100)),
            // A broken health check takes the same rollback path as a timeout.
            _ => return stop_trial(trial),
        }
    }
}

// Do not exchange a running bundle or use a PID obtained from a receipt.
// A concurrent exit is safe only after we confirm the child is gone.
fn stop_trial(trial: &mut Child) -> io::Result<bool> {
    match trial.kill() {
        Ok(()) => {
            trial.wait()?;
        }
        Err(e) if trial.try_wait()?.is_none() => return Err(e),
        Err(_) => {}
    }
    Ok(false)
}

#[cfg(test)]
#[path = "../install/swap_tests.rs"]
mod tests;

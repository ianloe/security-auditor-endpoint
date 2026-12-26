use std::path::Path;
use std::process::Command;

use thiserror::Error;

use crate::protocol::{CheckCategory, CollectorResult, HostInfo, PackageInfo};

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("tool path must be absolute: {0}")]
    NonAbsolutePath(String),
    #[error("tool not found at {0}")]
    NotFound(String),
    #[error("permission denied running {0}")]
    PermissionDenied(String),
    #[error("execution failed for {0}: {1}")]
    ExecFailed(String, String),
}

#[derive(Debug, Clone)]
pub struct ToolOutput {
    pub status_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Execute an OS tool strictly by absolute path with fixed arguments and no shell.
/// Clears environment variables to prevent PATH/LD_PRELOAD/DYLD injection.
pub fn run_fixed_tool(abs_path: &str, args: &[&str]) -> Result<ToolOutput, ToolError> {
    let path = Path::new(abs_path);
    if !path.is_absolute() {
        return Err(ToolError::NonAbsolutePath(abs_path.to_string()));
    }
    if !path.exists() {
        return Err(ToolError::NotFound(abs_path.to_string()));
    }

    let mut cmd = Command::new(path);
    cmd.args(args);
    cmd.env_clear();
    #[cfg(unix)]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    #[cfg(windows)]
    cmd.env("SystemRoot", r"C:\Windows");

    match cmd.output() {
        Ok(out) => Ok(ToolOutput {
            status_code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(ToolError::PermissionDenied(abs_path.to_string()))
        }
        Err(e) => Err(ToolError::ExecFailed(abs_path.to_string(), e.to_string())),
    }
}

pub trait Collector: Send + Sync {
    fn check_id(&self) -> &'static str;
    fn category(&self) -> CheckCategory;
    fn collect(&self) -> CollectorResult;
}

pub trait InventoryCollector: Send + Sync {
    fn collect_host(&self) -> HostInfo;
    fn collect_packages(&self) -> Vec<PackageInfo>;
}

/// Check if system is currently running on battery power.
pub fn is_on_battery() -> Option<bool> {
    let manager = starship_battery::Manager::new().ok()?;
    let mut batteries = manager.batteries().ok()?;
    if let Some(Ok(bat)) = batteries.next() {
        return Some(matches!(
            bat.state(),
            starship_battery::State::Discharging
        ));
    }
    Some(false)
}

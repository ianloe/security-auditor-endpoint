#![forbid(unsafe_code)]

use agent_core::collector::{Collector, InventoryCollector, is_on_battery};
use agent_core::protocol::{HostInfo, PackageInfo};
use sysinfo::System;

pub mod linux;
pub mod macos;
pub mod windows;

pub struct DefaultInventoryCollector;

impl InventoryCollector for DefaultInventoryCollector {
    fn collect_host(&self) -> HostInfo {
        HostInfo {
            hostname: System::host_name().unwrap_or_else(|_| "unknown".to_string()),
            os_family: std::env::consts::OS.to_string(),
            os_name: System::name().unwrap_or_else(|_| std::env::consts::OS.to_string()),
            os_version: System::os_version().unwrap_or_else(|_| "unknown".to_string()),
            patch_level: System::kernel_version().unwrap_or_else(|_| "unknown".to_string()),
            arch: std::env::consts::ARCH.to_string(),
            uptime_secs: System::uptime().unwrap_or(0),
            on_battery: is_on_battery(),
        }
    }

    fn collect_packages(&self) -> Vec<PackageInfo> {
        #[cfg(target_os = "linux")]
        {
            linux::collectors::collect_linux_packages()
        }
        #[cfg(target_os = "windows")]
        {
            windows::collectors::collect_windows_packages()
        }
        #[cfg(target_os = "macos")]
        {
            macos::collectors::collect_macos_packages()
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            Vec::new()
        }
    }
}

pub fn all_collectors() -> Vec<Box<dyn Collector>> {
    #[cfg(target_os = "linux")]
    {
        linux::collectors::linux_collectors()
    }
    #[cfg(target_os = "windows")]
    {
        windows::collectors::windows_collectors()
    }
    #[cfg(target_os = "macos")]
    {
        macos::collectors::macos_collectors()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Vec::new()
    }
}

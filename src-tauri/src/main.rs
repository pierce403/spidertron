#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::time::Duration;

fn main() {
    let launch_exe = std::env::current_exe().ok();
    let raw_args: Vec<String> = std::env::args().skip(1).collect();

    let mut no_auto_update = false;
    let mut wait_pid: Option<u32> = None;
    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--version" | "-V" => {
                println!(
                    "{}",
                    spidertron_core::build_info::format_version_line("spidertron-desktop")
                );
                return;
            }
            "--about" => {
                println!(
                    "{}",
                    spidertron_core::build_info::format_about_block("spidertron-desktop")
                );
                return;
            }
            "--no-auto-update" => {
                no_auto_update = true;
            }
            "--browser" => {
                let url = raw_args.get(i + 1).filter(|next| !next.starts_with("--"));
                if url.is_some() {
                    i += 1;
                }
                std::env::set_var("SPIDERTRON_OPEN_BROWSER", url.map_or("", String::as_str));
            }
            arg if arg.starts_with("--browser=") => {
                std::env::set_var("SPIDERTRON_OPEN_BROWSER", &arg["--browser=".len()..]);
            }
            "--wait-pid" => {
                if let Some(val) = raw_args.get(i + 1) {
                    wait_pid = val.parse::<u32>().ok();
                    i += 1;
                }
            }
            arg if arg.starts_with("--wait-pid=") => {
                wait_pid = arg["--wait-pid=".len()..].parse::<u32>().ok();
            }
            _ => {}
        }
        i += 1;
    }

    if let Some(old_pid) = wait_pid {
        spidertron_core::updater::wait_for_pid_exit(old_pid, Duration::from_secs(10));
    }

    let launch_args = spidertron_core::updater::filter_restart_args(&raw_args);
    spidertron_desktop_lib::run(no_auto_update, launch_exe, launch_args);
}

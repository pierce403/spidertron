#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let mut no_auto_update = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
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
            _ => {}
        }
    }
    spidertron_desktop_lib::run(no_auto_update);
}

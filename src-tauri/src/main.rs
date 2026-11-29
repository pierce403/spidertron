#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let mut args = std::env::args().skip(1);
    if let Some(first) = args.next() {
        match first.as_str() {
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
            _ => {}
        }
    }
    spidertron_desktop_lib::run();
}

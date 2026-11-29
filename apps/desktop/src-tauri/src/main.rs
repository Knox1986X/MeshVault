#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("browser") && args.next().as_deref() == Some("host") {
        if let Err(e) = meshvault_desktop_lib::run_browser_stdio_host() {
            eprintln!("meshvault browser host error: {e}");
            std::process::exit(1);
        }
        return;
    }
    meshvault_desktop_lib::run()
}

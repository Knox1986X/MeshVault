#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// VaultX desktop shell: a minimal Tauri window around the tested web build.
// No plugins are enabled — the page cannot reach any native API beyond
// rendering (capability `core:default` only). Vault data lives in the
// webview's IndexedDB, encrypted with keys derived in the page.
fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_opener::init())
        .run(tauri::generate_context!())
        .expect("error while running VaultX");
}

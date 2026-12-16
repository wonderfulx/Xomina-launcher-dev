// UI commands about accounts: Discord status, Microsoft and Ely.by login, skins and capes.
// The launcher never sees the password: login uses a code on the Microsoft or Ely.by site. Tokens are not given to the UI, they come from secrets.rs.
use crate::{discord, engine};

/// Discord's socket lives on its own thread: a client that accepts the pipe and
/// then answers nothing used to freeze the window, because a synchronous
/// command runs on the main thread.
#[tauri::command]
pub async fn discord_presence(
    details: String,
    state: String,
    playing: bool,
    large_image: Option<String>,
    large_text: Option<String>,
    join_url: Option<String>,
    profile_slug: Option<String>,
) -> discord::DiscordStatus {
    discord::set_activity(discord::Presence {
        details,
        state,
        playing,
        large_image: large_image.unwrap_or_default(),
        large_text: large_text.unwrap_or_default(),
        join_url: join_url.unwrap_or_default(),
        profile_slug: profile_slug.unwrap_or_default(),
    })
    .await;
    discord::status()
}

#[tauri::command]
pub fn discord_status() -> discord::DiscordStatus { discord::status() }

#[tauri::command]
pub async fn discord_reconnect() -> discord::DiscordStatus {
    discord::reconnect().await;
    discord::status()
}

#[tauri::command]
pub async fn discord_clear() { discord::clear().await; }

#[tauri::command]
pub async fn xomina_register(username: String, password: String) -> Result<serde_json::Value, String> {
    engine::xomina_register(username, password).await
}

#[tauri::command]
pub async fn xomina_login(username: String, password: String) -> Result<serde_json::Value, String> {
    engine::xomina_login(username, password).await
}

#[tauri::command]
pub async fn xomina_recover(
    username: String,
    recovery_code: String,
    new_password: String,
) -> Result<serde_json::Value, String> {
    engine::xomina_recover(username, recovery_code, new_password).await
}

#[tauri::command]
pub async fn xomina_refresh() -> Result<serde_json::Value, String> {
    engine::xomina_refresh().await
}

#[tauri::command]
pub async fn xomina_me() -> Result<serde_json::Value, String> {
    engine::xomina_me().await
}

#[tauri::command(async)]
pub fn xomina_session_present() -> Result<bool, String> {
    engine::xomina_session_present()
}

#[tauri::command]
pub async fn xomina_session_status() -> Result<bool, String> {
    engine::xomina_session_status().await
}

#[tauri::command]
pub async fn xomina_logout() -> Result<(), String> {
    engine::xomina_logout().await
}

#[tauri::command]
pub async fn ms_device_start() -> Result<serde_json::Value, String> { engine::ms_device_start().await }

#[tauri::command]
pub async fn ms_device_poll(device_code: String) -> Result<serde_json::Value, String> {
    engine::ms_login_poll(device_code).await
}

/// Binds the finished Microsoft login to the account row the frontend created.
#[tauri::command(async)]
pub fn ms_session_commit(device_code: String, account_id: String) -> Result<(), String> {
    engine::ms_login_commit(&device_code, &account_id)
}

#[tauri::command]
pub async fn ms_session_refresh(account_id: String) -> Result<serde_json::Value, String> {
    engine::ms_session_refresh(&account_id).await
}

#[tauri::command]
pub async fn ms_session_validate(account_id: String) -> Result<serde_json::Value, String> {
    engine::ms_session_validate(&account_id).await
}

#[tauri::command(async)]
pub fn ms_session_forget(account_id: String) -> Result<(), String> {
    engine::ms_forget(&account_id)
}


/// Submits a moderation report using the Millida session held by the native vault.
/// The bearer token is sent only to our fixed Supabase Edge Function endpoint.
#[tauri::command]
pub async fn submit_moderation_report(
    target_subject: String,
    category: String,
    details: String,
) -> Result<serde_json::Value, String> {
    let target_subject = target_subject.trim();
    let details = details.trim();
    if target_subject.is_empty() || target_subject.len() > 200 || details.len() > 2000 {
        return Err("invalid moderation report".into());
    }
    if !matches!(
        category.as_str(),
        "harassment" | "threats" | "minor_safety" | "sexual_exploitation" |
        "drugs" | "terrorism" | "spam" | "other"
    ) {
        return Err("invalid moderation category".into());
    }
    let token = engine::millida_token().ok_or_else(|| "войдите в аккаунт Millida".to_string())?;
    const ENDPOINT: &str = "https://icyeudgyojugijrqwkpd.supabase.co/functions/v1/submit-moderation-report";
    const PUBLISHABLE_KEY: &str = "sb_publishable_E_ANSoRreSbUmgq03rgGIQ_3wHjIPVL";
    const MAX_RESPONSE_BYTES: usize = 16 * 1024;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "не удалось подготовить защищённое соединение".to_string())?;
    let mut response = client
        .post(ENDPOINT)
        .header("apikey", PUBLISHABLE_KEY)
        .bearer_auth(token)
        .json(&serde_json::json!({
            "target_issuer": "millida",
            "target_subject": target_subject,
            "category": category,
            "details": details
        }))
        .send()
        .await
        .map_err(|_| "не удалось отправить жалобу: проверьте соединение".to_string())?;

    let status = response.status();
    if response.content_length().is_some_and(|n| n > MAX_RESPONSE_BYTES as u64) {
        return Err("ответ сервера слишком велик".into());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "ошибка чтения ответа сервера".to_string())? {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err("ответ сервера слишком велик".into());
        }
        bytes.extend_from_slice(&chunk);
    }

    if !status.is_success() {
        return Err(match status.as_u16() {
            401 => "сессия Millida истекла — войдите снова".into(),
            413 => "жалоба слишком большая".into(),
            429 => "слишком много жалоб; попробуйте позже".into(),
            503 => "служба жалоб временно недоступна".into(),
            _ => format!("не удалось отправить жалобу (HTTP {})", status.as_u16()),
        });
    }

    let result: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| "сервер вернул некорректный ответ".to_string())?;
    if result.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
        || result.get("report_id").and_then(serde_json::Value::as_str).is_none()
    {
        return Err("сервер не подтвердил отправку жалобы".into());
    }
    Ok(result)
}

/// The account list the core keeps (accounts.json); None until the window has handed its list over once.
#[tauri::command(async)]
pub fn accounts_load() -> Option<engine::AccountBook> {
    engine::accounts_book()
}

/// The window's list goes to the core after every change. Rows are cut down to the whitelist there: no token, no face.
#[tauri::command(async)]
pub fn accounts_sync(accounts: Vec<serde_json::Value>, active: String) -> Result<(), String> {
    engine::accounts_replace(accounts, &active).map(|_| ())
}

#[tauri::command]
pub async fn mc_textures(query: String) -> Result<serde_json::Value, String> { engine::mc_textures(query).await }

// The Microsoft token comes from the protected storage and goes only to Microsoft/Mojang requests (profile, cape, skin).
fn licensed_token(account_id: &str) -> Result<String, String> {
    engine::mc_token(account_id).ok_or_else(|| "вход по лицензии Microsoft устарел".to_string())
}

#[tauri::command]
pub async fn ms_profile(account_id: String) -> Result<serde_json::Value, String> {
    engine::ms_profile(licensed_token(&account_id)?).await
}

#[tauri::command]
pub async fn ms_set_cape(account_id: String, cape_id: String) -> Result<serde_json::Value, String> {
    engine::ms_set_cape(licensed_token(&account_id)?, cape_id).await
}

#[tauri::command]
pub async fn ms_upload_skin(account_id: String, png_base64: String, slim: bool) -> Result<serde_json::Value, String> {
    engine::ms_upload_skin_png(licensed_token(&account_id)?, png_base64, slim).await
}

#[tauri::command]
pub async fn ms_reset_skin(account_id: String) -> Result<serde_json::Value, String> {
    engine::ms_reset_skin(licensed_token(&account_id)?).await
}

#[derive(serde::Serialize)]
pub struct SessionStatus {
    pub millida: bool,
    pub accounts: std::collections::HashMap<String, bool>,
}

/// The only session fact the webview gets: which sessions are stored.
#[tauri::command(async)]
pub fn session_status(account_ids: Vec<String>) -> Result<SessionStatus, String> {
    let (millida, accounts) = engine::session_presence(&account_ids)?;
    Ok(SessionStatus { millida, accounts })
}

/// Whether our API answers, for playing without signing in while it is down: no token is sent.
#[tauri::command]
pub async fn api_reachability() -> engine::Reachability {
    engine::api_reachability().await
}

#[tauri::command]
pub async fn millida_login_poll(device_code: String) -> Result<serde_json::Value, String> {
    engine::millida_login_poll(device_code).await
}

#[tauri::command(async)]
pub fn millida_logout() -> Result<(), String> {
    engine::millida_sign_out()
}

#[tauri::command]
pub async fn millida_api(
    path: String,
    method: String,
    body: Option<serde_json::Value>,
    market: Option<String>,
    lang: Option<String>,
    tz: Option<String>,
) -> Result<serde_json::Value, String> {
    if !engine::webview_path_allowed(&path) {
        return Err("bad path".into());
    }
    let market = engine::market_header(market.as_deref())?;
    let lang = engine::lang_header(lang.as_deref())?;
    let zone = engine::tz_header(tz.as_deref());
    engine::millida_api_auth_in(path, method, body, market, lang, zone).await
}

/// Raw-body upload for the website hosting screens (files, resource pack). The webview sends the bytes as
/// the invoke body and names the target in headers (`x-path`, `x-method`, `x-upload-id`); the token is
/// added here, and only the hosting upload routes pass `upload_route_allowed`. Progress goes out as the
/// `remote-upload-progress` event `{ id, sent, total }`.
#[tauri::command]
pub async fn millida_upload_raw(app: tauri::AppHandle, request: tauri::ipc::Request<'_>) -> Result<serde_json::Value, String> {
    use tauri::Emitter;
    let header = |name: &str| request.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let path = header("x-path");
    let method = header("x-method").to_uppercase();
    let id = header("x-upload-id");
    if id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("bad path".into());
    }
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else {
        return Err("bad body".into());
    };
    if !engine::upload_route_allowed(&path, &method) {
        return Err("bad path".into());
    }
    let total = bytes.len() as u64;
    let data = std::sync::Arc::new(bytes.to_vec());
    let last = std::sync::atomic::AtomicU64::new(0);
    let progress: std::sync::Arc<dyn Fn(u64) + Send + Sync> = std::sync::Arc::new(move |sent| {
        use std::sync::atomic::Ordering;
        let before = last.load(Ordering::Relaxed);
        if sent == total || sent >= before + 256 * 1024 {
            last.store(sent, Ordering::Relaxed);
            let _ = app.emit("remote-upload-progress", serde_json::json!({ "id": id, "sent": sent, "total": total }));
        }
    });
    engine::millida_upload_raw_auth(path, method, data, progress).await
}

#[tauri::command(async)]
pub fn set_local_skin(skin: Option<String>, cape: Option<String>, slim: bool) -> Result<(), String> {
    engine::set_local_skin(skin, cape, slim)
}

/// Why the applied skin is not in the game. The webview names the account it
/// shows, never a URL: the address of our own API is the core's to know.
#[tauri::command]
pub async fn skin_diagnose(nick: String, online: bool, kind: Option<String>) -> serde_json::Value {
    engine::skin_diagnose(&nick, online, kind.as_deref() == Some("microsoft")).await
}

#[tauri::command(async)]
pub fn list_textures(kind: String) -> Result<Vec<engine::TextureEntry>, String> {
    engine::list_textures(&kind)
}

#[tauri::command(async)]
pub fn save_texture(kind: String, name: String, data: String, slim: bool) -> Result<Vec<engine::TextureEntry>, String> {
    engine::save_texture(&kind, &name, &data, slim)
}

#[tauri::command]
pub async fn fetch_texture(url: String) -> Result<String, String> {
    engine::fetch_texture(url).await
}

#[tauri::command]
pub async fn export_png(name: String, data: String) -> Result<Option<String>, String> {
    let bytes = engine::png_bytes(&data)?;
    let suggested = engine::file_stem(&name) + ".png";
    let dest = engine::save_file(engine::dialog().set_file_name(&suggested).set_title(crate::engine::ui("Куда сохранить"))).await;
    let Some(dest) = dest else { return Ok(None) };

    std::fs::write(&dest, &bytes).map_err(|e| e.to_string())?;
    Ok(Some(dest.to_string_lossy().to_string()))
}

#[tauri::command(async)]
pub fn delete_texture(kind: String, file: String) -> Result<Vec<engine::TextureEntry>, String> {
    engine::delete_texture(&kind, &file)
}

#[tauri::command(async)]
pub fn set_texture_slim(kind: String, file: String, slim: bool, manual: bool) -> Result<Vec<engine::TextureEntry>, String> {
    engine::set_texture_slim(&kind, &file, slim, manual)
}

#[tauri::command(async)]
pub fn rename_texture(kind: String, file: String, name: String) -> Result<Vec<engine::TextureEntry>, String> {
    engine::rename_texture(&kind, &file, &name)
}

#[tauri::command]
pub async fn head_avatar(nick: String, size: Option<u32>) -> Result<String, String> {
    engine::head_avatar(nick, size).await
}

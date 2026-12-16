// Xomina account authentication. Secrets stay in the native OS vault; the webview receives account facts only.
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;

const AUTH_ENDPOINT: &str = "https://icyeudgyojugijrqwkpd.supabase.co/functions/v1/xomina-auth";
const PUBLISHABLE_KEY: &str = "sb_publishable_E_ANSoRreSbUmgq03rgGIQ_3wHjIPVL";
const ACCESS_KEY: &str = "xomina-access-token";
const REFRESH_KEY: &str = "xomina-refresh-token";
const MAX_RESPONSE_BYTES: usize = 16 * 1024;

fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "не удалось подготовить защищённое соединение".to_string())
}

async fn request(action: &str, mut body: Value, access: Option<&str>) -> Result<Value, String> {
    let object = body.as_object_mut().ok_or_else(|| "invalid request".to_string())?;
    object.insert("action".into(), Value::String(action.to_string()));

    let mut call = client()?
        .post(AUTH_ENDPOINT)
        .header("apikey", PUBLISHABLE_KEY)
        .header("content-type", "application/json")
        .json(&body);

    if let Some(token) = access {
        call = call.bearer_auth(token);
    }

    let mut response = call.send().await
        .map_err(|_| "не удалось связаться с сервером Xomina".to_string())?;
    let status = response.status();
    if response.content_length().is_some_and(|n| n > MAX_RESPONSE_BYTES as u64) {
        return Err("ответ сервера Xomina слишком велик".into());
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await
        .map_err(|_| "ошибка чтения ответа сервера Xomina".to_string())?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err("ответ сервера Xomina слишком велик".into());
        }
        bytes.extend_from_slice(&chunk);
    }

    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| "сервер Xomina вернул некорректный ответ".to_string())?;

    if !status.is_success() {
        let code = value.get("error").and_then(Value::as_str).unwrap_or("request_failed");
        return Err(format!("xomina_http_{}:{}", status.as_u16(), code));
    }
    Ok(value)
}

fn valid_username(value: &str) -> bool {
    (3..=24).contains(&value.len())
        && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn valid_password(value: &str) -> bool {
    (12..=72).contains(&value.len())
}

fn save_tokens(value: &Value) -> Result<(), String> {
    let access = value.get("access_token").and_then(Value::as_str).unwrap_or_default();
    let refresh = value.get("refresh_token").and_then(Value::as_str).unwrap_or_default();
    if access.len() != 64 || refresh.len() != 64
        || !access.bytes().all(|b| b.is_ascii_hexdigit())
        || !refresh.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("сервер Xomina не выдал корректную сессию".into());
    }
    crate::secrets::set_many(vec![
        (ACCESS_KEY.to_string(), access.to_string()),
        (REFRESH_KEY.to_string(), refresh.to_string()),
    ])
}

fn public_result(mut value: Value) -> Value {
    if let Some(object) = value.as_object_mut() {
        object.remove("access_token");
        object.remove("refresh_token");
        object.remove("session_id");
    }
    value
}

fn clear_tokens() -> Result<(), String> {
    crate::secrets::delete(ACCESS_KEY)?;
    crate::secrets::delete(REFRESH_KEY)
}

pub async fn xomina_register(username: String, password: String) -> Result<Value, String> {
    let _guard = me_lock().lock().await;
    let username = username.trim().to_ascii_lowercase();
    if !valid_username(&username) || !valid_password(&password) {
        return Err("имя: 3–24 символа (a-z, 0-9, _); пароль: 12–72 байта".into());
    }
    let value = request("register", json!({
        "username": username,
        "password": password,
        "client_label": "Xomina Launcher"
    }), None).await?;
    save_tokens(&value)?;
    Ok(public_result(value))
}

pub async fn xomina_login(username: String, password: String) -> Result<Value, String> {
    let _guard = me_lock().lock().await;
    let username = username.trim().to_ascii_lowercase();
    if !valid_username(&username) || !valid_password(&password) {
        return Err("проверьте имя пользователя и пароль".into());
    }
    let value = request("login", json!({
        "username": username,
        "password": password,
        "client_label": "Xomina Launcher"
    }), None).await?;
    save_tokens(&value)?;
    Ok(public_result(value))
}

fn me_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn refresh_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

async fn refresh_tokens() -> Result<Value, String> {
    let _guard = refresh_lock().lock().await;
    let refresh = crate::secrets::get_many(&[REFRESH_KEY])?
        .into_iter()
        .next()
        .flatten()
        .filter(|value| value.len() == 64)
        .ok_or_else(|| "unauthorized".to_string())?;
    let value = match request("refresh", json!({ "refresh_token": refresh }), None).await {
        Ok(value) => value,
        Err(error) if error.starts_with("xomina_http_401:") => {
            let _ = clear_tokens();
            return Err("unauthorized".into());
        }
        Err(error) => return Err(error),
    };
    save_tokens(&value)?;
    Ok(public_result(value))
}

pub async fn xomina_recover(
    username: String,
    recovery_code: String,
    new_password: String,
) -> Result<Value, String> {
    let _guard = me_lock().lock().await;
    let username = username.trim().to_ascii_lowercase();
    let recovery_code = recovery_code.trim().to_ascii_lowercase();
    if !valid_username(&username) || !valid_password(&new_password)
        || recovery_code.len() != 48
        || !recovery_code.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("проверьте имя, код восстановления и новый пароль".into());
    }
    let value = request("recover", json!({
        "username": username,
        "recovery_code": recovery_code,
        "new_password": new_password,
        "client_label": "Xomina Launcher"
    }), None).await?;
    save_tokens(&value)?;
    Ok(public_result(value))
}

pub async fn xomina_refresh() -> Result<Value, String> {
    let _guard = me_lock().lock().await;
    refresh_tokens().await
}

pub async fn xomina_me() -> Result<Value, String> {
    let _guard = me_lock().lock().await;
    let access = crate::secrets::get_many(&[ACCESS_KEY])?
        .into_iter()
        .next()
        .flatten();
    if let Some(token) = access.filter(|value| value.len() == 64) {
        match request("me", json!({}), Some(&token)).await {
            Ok(value) => return Ok(public_result(value)),
            Err(error) if error.starts_with("xomina_http_401:") => {}
            Err(error) => return Err(error),
        }
    }

    refresh_tokens().await?;
    let token = crate::secrets::get_many(&[ACCESS_KEY])?
        .into_iter()
        .next()
        .flatten()
        .filter(|value| value.len() == 64)
        .ok_or_else(|| "unauthorized".to_string())?;
    let value = request("me", json!({}), Some(&token)).await
        .map_err(|error| if error.starts_with("xomina_http_401:") { "unauthorized".into() } else { error })?;
    Ok(public_result(value))
}

pub fn xomina_session_present() -> Result<bool, String> {
    let keys = vec![ACCESS_KEY.to_string(), REFRESH_KEY.to_string()];
    let present = crate::secrets::present(&keys)?;
    // A refresh token is sufficient to restore the short-lived access token.
    // Do not falsely sign the user out if the access-token entry was lost independently.
    Ok(present.get(REFRESH_KEY).copied().unwrap_or(false))
}

pub async fn xomina_session_status() -> Result<bool, String> {
    match xomina_me().await {
        Ok(_) => Ok(true),
        Err(error) if error == "unauthorized" => Ok(false),
        Err(error) => Err(error),
    }
}

pub async fn xomina_logout() -> Result<(), String> {
    let _me_guard = me_lock().lock().await;
    let _refresh_guard = refresh_lock().lock().await;
    let refresh = crate::secrets::get_many(&[REFRESH_KEY])?
        .into_iter()
        .next()
        .flatten();
    let local = clear_tokens();
    if let Some(token) = refresh {
        // Local sign-out must still complete during an outage; the server-side access token
        // expires shortly and refresh-token rotation prevents reuse after a successful logout.
        let _ = request("logout", json!({ "refresh_token": token }), None).await;
    }
    local
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_validation_is_ascii_and_bounded() {
        assert!(valid_username("xomina_2026"));
        assert!(valid_username("abc"));
        assert!(!valid_username("ab"));
        assert!(!valid_username("BadName"));
        assert!(!valid_username("bad name"));
        assert!(!valid_username("x".repeat(25).as_str()));
    }

    #[test]
    fn password_validation_uses_utf8_byte_length() {
        assert!(!valid_password("short"));
        assert!(valid_password("a-strong-password"));
        assert!(!valid_password(&"я".repeat(37)));
    }

    #[test]
    fn public_auth_result_never_exposes_session_credentials() {
        let value = json!({
            "access_token": "secret-access",
            "refresh_token": "secret-refresh",
            "session_id": "internal-session",
            "user": { "id": "account-id", "username": "xomina_user" },
            "recovery_code": "one-time-code"
        });
        let public = public_result(value);
        assert!(public.get("access_token").is_none());
        assert!(public.get("refresh_token").is_none());
        assert!(public.get("session_id").is_none());
        assert_eq!(public["user"]["username"], "xomina_user");
        assert_eq!(public["recovery_code"], "one-time-code");
    }
}

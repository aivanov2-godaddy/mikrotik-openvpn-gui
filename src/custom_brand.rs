//! Bounded website branding import. Fetched markup is parsed as data, never served as code.
use crate::{ApiError, AppState, api_error, require_owner, validate_csrf};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use regex::Regex;
use reqwest::{Client, Url, redirect::Policy};
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tower_sessions::Session;
use uuid::Uuid;

type Error = (StatusCode, Json<ApiError>);
fn bad(code: &'static str) -> Error {
    api_error(StatusCode::BAD_REQUEST, code)
}
fn unavailable() -> Error {
    api_error(StatusCode::SERVICE_UNAVAILABLE, "branding_unavailable")
}
const PAGE_LIMIT: usize = 1024 * 1024;
const ASSET_LIMIT: usize = 512 * 1024;
const CSS_LIMIT: usize = 512 * 1024;
const DRAFT_TTL: i64 = 600;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/branding", get(read).post(apply))
        .route("/api/branding/scan", post(scan))
        .route("/api/branding/logo", get(logo))
        .route("/api/branding/font", get(font))
        .route("/api/branding/preview/{id}/logo", get(preview_logo))
        .route("/api/branding/preview/{id}/font", get(preview_font))
}
#[derive(Deserialize)]
struct ScanRequest {
    url: String,
}
#[derive(Deserialize)]
struct ApplyRequest {
    scan_id: String,
}
#[derive(FromRow)]
struct BrandRow {
    revision: String,
    source_url: String,
    site_name: String,
    primary_color: String,
    background_color: String,
    text_color: String,
    font_family: String,
    logo: Option<Vec<u8>>,
    font: Option<Vec<u8>>,
}
#[derive(Serialize)]
struct PublicBrand {
    enabled: bool,
    revision: String,
    source_url: String,
    site_name: String,
    primary_color: String,
    background_color: String,
    text_color: String,
    font_family: String,
    logo_url: Option<String>,
    font_url: Option<String>,
}
#[derive(Serialize)]
struct ScanResult {
    scan_id: String,
    source_url: String,
    site_name: String,
    primary_color: String,
    background_color: String,
    text_color: String,
    font_family: String,
    logo_url: Option<String>,
    font_url: Option<String>,
    warnings: Vec<String>,
}
impl BrandRow {
    fn public(self) -> PublicBrand {
        PublicBrand {
            enabled: true,
            revision: self.revision,
            source_url: self.source_url,
            site_name: self.site_name,
            primary_color: self.primary_color,
            background_color: self.background_color,
            text_color: self.text_color,
            font_family: self.font_family,
            logo_url: self.logo.map(|_| "/api/branding/logo".to_owned()),
            font_url: self.font.map(|_| "/api/branding/font".to_owned()),
        }
    }
}
async fn read(State(s): State<AppState>) -> Result<Json<PublicBrand>, Error> {
    let row=sqlx::query_as::<_,BrandRow>("SELECT revision,source_url,site_name,primary_color,background_color,text_color,font_family,logo,font FROM custom_brand WHERE id=1").fetch_optional(&s.database).await.map_err(|_|unavailable())?;
    Ok(Json(row.map(BrandRow::public).unwrap_or(PublicBrand {
        enabled: false,
        revision: String::new(),
        source_url: String::new(),
        site_name: String::new(),
        primary_color: "#4d8cbb".into(),
        background_color: "#101829".into(),
        text_color: "#f5f8ff".into(),
        font_family: "sans-serif".into(),
        logo_url: None,
        font_url: None,
    })))
}
async fn apply(
    State(s): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(input): Json<ApplyRequest>,
) -> Result<Json<PublicBrand>, Error> {
    validate_csrf(&session, &headers).await?;
    require_owner(&session).await?;
    if Uuid::parse_str(&input.scan_id).is_err() {
        return Err(bad("branding_invalid_scan"));
    }
    let revision = Uuid::new_v4().to_string();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let result=sqlx::query("INSERT INTO custom_brand(id,revision,source_url,site_name,primary_color,background_color,text_color,font_family,logo,logo_mime,font) SELECT 1,?,source_url,site_name,primary_color,background_color,text_color,font_family,logo,logo_mime,font FROM custom_brand_drafts WHERE id=? AND expires_at>? ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,source_url=excluded.source_url,site_name=excluded.site_name,primary_color=excluded.primary_color,background_color=excluded.background_color,text_color=excluded.text_color,font_family=excluded.font_family,logo=excluded.logo,logo_mime=excluded.logo_mime,font=excluded.font")
 .bind(revision).bind(&input.scan_id).bind(now).execute(&s.database).await.map_err(|_|unavailable())?;
    if result.rows_affected() != 1 {
        return Err(bad("branding_scan_expired"));
    }
    read(State(s)).await
}
async fn logo(State(s): State<AppState>) -> Result<Response, Error> {
    asset(&s, None, false).await
}
async fn font(State(s): State<AppState>) -> Result<Response, Error> {
    asset(&s, None, true).await
}
async fn preview_logo(
    State(s): State<AppState>,
    session: Session,
    Path(id): Path<String>,
) -> Result<Response, Error> {
    require_owner(&session).await?;
    asset(&s, Some(id), false).await
}
async fn preview_font(
    State(s): State<AppState>,
    session: Session,
    Path(id): Path<String>,
) -> Result<Response, Error> {
    require_owner(&session).await?;
    asset(&s, Some(id), true).await
}
async fn asset(s: &AppState, id: Option<String>, is_font: bool) -> Result<Response, Error> {
    let row: Option<(Option<Vec<u8>>, Option<String>, Option<Vec<u8>>)> = if let Some(id) = id {
        if Uuid::parse_str(&id).is_err() {
            return Err(bad("branding_invalid_scan"));
        }
        sqlx::query_as(
            "SELECT logo,logo_mime,font FROM custom_brand_drafts WHERE id=? AND expires_at>?",
        )
        .bind(id)
        .bind(time::OffsetDateTime::now_utc().unix_timestamp())
        .fetch_optional(&s.database)
        .await
        .map_err(|_| unavailable())?
    } else {
        sqlx::query_as("SELECT logo,logo_mime,font FROM custom_brand WHERE id=1")
            .fetch_optional(&s.database)
            .await
            .map_err(|_| unavailable())?
    };
    let (logo, mime, font) =
        row.ok_or_else(|| api_error(StatusCode::NOT_FOUND, "branding_asset_missing"))?;
    let (bytes, ty) = if is_font {
        (font, "font/woff2".to_string())
    } else {
        (logo, mime.unwrap_or_default())
    };
    let bytes = bytes.ok_or_else(|| api_error(StatusCode::NOT_FOUND, "branding_asset_missing"))?;
    Ok((
        [
            (header::CONTENT_TYPE, ty),
            (header::CACHE_CONTROL, "no-store".into()),
        ],
        bytes,
    )
        .into_response())
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || o[0] >= 224
                || o[0] == 169 && o[1] == 254
                || o[0] == 172 && (16..=31).contains(&o[1])
                || o[0] == 192 && o[1] == 168
                || o[0] == 100 && (64..=127).contains(&o[1])
                || o[0] == 198 && (o[1] == 18 || o[1] == 19)
                || o[0] == 192 && o[1] == 0
                || o[0] == 198 && o[1] == 51 && o[2] == 100
                || o[0] == 203 && o[1] == 0 && o[2] == 113)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && (s[1] == 0xdb8 || s[1] < 0x0200))
                && s[0] != 0x2002
                && a.to_ipv4_mapped().is_none()
        }
    }
}
async fn fetch(input: &Url, limit: usize) -> Result<(Url, Vec<u8>), Error> {
    let mut url = input.clone();
    for _ in 0..=3 {
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || !matches!(url.port_or_known_default(), Some(80 | 443))
        {
            return Err(bad("branding_unsafe_url"));
        }
        let host = url
            .host_str()
            .ok_or_else(|| bad("branding_unsafe_url"))?
            .to_owned();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| bad("branding_unsafe_url"))?;
        if host.eq_ignore_ascii_case("localhost")
            || host.ends_with(".localhost")
            || host.ends_with(".local")
        {
            return Err(bad("branding_unsafe_url"));
        }
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        .map_err(|_| bad("branding_fetch_failed"))?
        .map_err(|_| bad("branding_fetch_failed"))?
        .collect();
        if addrs.is_empty() || addrs.iter().any(|a| !public_ip(a.ip())) {
            return Err(bad("branding_unsafe_url"));
        }
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .resolve_to_addrs(&host, &addrs)
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(8))
            .build()
            .map_err(|_| unavailable())?;
        let mut response = client
            .get(url.clone())
            .header(header::USER_AGENT, "OpenVPN-Portal-Brand-Importer/1.0")
            .send()
            .await
            .map_err(|_| bad("branding_fetch_failed"))?;
        if response.status().is_redirection() {
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| bad("branding_fetch_failed"))?;
            url = url.join(location).map_err(|_| bad("branding_unsafe_url"))?;
            continue;
        }
        if !response.status().is_success()
            || response.content_length().is_some_and(|n| n > limit as u64)
        {
            return Err(bad("branding_fetch_failed"));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| bad("branding_fetch_failed"))?
        {
            if bytes.len() + chunk.len() > limit {
                return Err(bad("branding_asset_too_large"));
            }
            bytes.extend_from_slice(&chunk);
        }
        return Ok((url, bytes));
    }
    Err(bad("branding_too_many_redirects"))
}
fn selector(s: &str) -> Selector {
    Selector::parse(s).expect("fixed selector")
}
fn clean_name(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}
fn safe_font(s: &str) -> String {
    let first = s
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches(['\'', '"']);
    let value = clean_name(first, 64);
    if value.is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_'))
    {
        "sans-serif".into()
    } else {
        value
    }
}
fn hex_color(s: &str) -> Option<String> {
    let s = s.trim();
    if s.len() == 7 && s.starts_with('#') && s[1..].bytes().all(|x| x.is_ascii_hexdigit()) {
        Some(s.to_ascii_lowercase())
    } else if s.len() == 4 && s.starts_with('#') && s[1..].bytes().all(|x| x.is_ascii_hexdigit()) {
        let b = s.as_bytes();
        Some(
            format!(
                "#{}{}{}{}{}{}",
                b[1] as char, b[1] as char, b[2] as char, b[2] as char, b[3] as char, b[3] as char
            )
            .to_ascii_lowercase(),
        )
    } else {
        None
    }
}
fn dimensions_ok(w: u32, h: u32) -> bool {
    w > 0 && h > 0 && w <= 4096 && h <= 4096 && w.saturating_mul(h) <= 12_000_000
}
fn jpeg_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if !data.starts_with(&[0xff, 0xd8]) {
        return None;
    }
    let mut i = 2usize;
    while i + 4 <= data.len() {
        if data[i] != 0xff {
            return None;
        }
        while i < data.len() && data[i] == 0xff {
            i += 1
        }
        let marker = *data.get(i)?;
        i += 1;
        if marker == 0xd9 || marker == 0xda {
            return None;
        }
        if marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            continue;
        }
        let len = u16::from_be_bytes([*data.get(i)?, *data.get(i + 1)?]) as usize;
        if len < 2 || i + len > data.len() {
            return None;
        }
        if matches!(marker,0xc0..=0xc3|0xc5..=0xc7|0xc9..=0xcb|0xcd..=0xcf) && len >= 7 {
            return Some((
                u16::from_be_bytes([data[i + 5], data[i + 6]]) as u32,
                u16::from_be_bytes([data[i + 3], data[i + 4]]) as u32,
            ));
        }
        i += len;
    }
    None
}
fn raster(data: &[u8]) -> Option<&'static str> {
    if data.len() >= 24 && &data[..8] == b"\x89PNG\r\n\x1a\n" && &data[12..16] == b"IHDR" {
        let w = u32::from_be_bytes(data[16..20].try_into().ok()?);
        let h = u32::from_be_bytes(data[20..24].try_into().ok()?);
        if dimensions_ok(w, h) {
            return Some("image/png");
        }
    } else if data.starts_with(&[0xff, 0xd8, 0xff]) {
        if let Some((w, h)) = jpeg_dimensions(data) {
            if dimensions_ok(w, h) {
                return Some("image/jpeg");
            }
        }
    } else if data.len() >= 30 && data.starts_with(b"RIFF") && &data[8..16] == b"WEBPVP8X" {
        let w = 1 + u32::from_le_bytes([data[24], data[25], data[26], 0]);
        let h = 1 + u32::from_le_bytes([data[27], data[28], data[29], 0]);
        if dimensions_ok(w, h) {
            return Some("image/webp");
        }
    }
    None
}
fn ico_png(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 22 || &data[..4] != b"\0\0\x01\0" {
        return None;
    }
    let count = u16::from_le_bytes([data[4], data[5]]) as usize;
    if count == 0 || count > 32 || 6 + count * 16 > data.len() {
        return None;
    }
    for n in 0..count {
        let i = 6 + n * 16;
        let len = u32::from_le_bytes(data[i + 8..i + 12].try_into().ok()?) as usize;
        let offset = u32::from_le_bytes(data[i + 12..i + 16].try_into().ok()?) as usize;
        if let Some(part) = data.get(offset..offset.checked_add(len)?) {
            if raster(part) == Some("image/png") {
                return Some(part);
            }
        }
    }
    None
}
fn woff2(data: &[u8]) -> bool {
    data.len() >= 48
        && data.starts_with(b"wOF2")
        && u32::from_be_bytes(data[8..12].try_into().unwrap()) as usize == data.len()
        && matches!(
            u32::from_be_bytes(data[16..20].try_into().unwrap()),
            1..=8_388_608
        )
}
struct Parsed {
    name: String,
    primary: Option<String>,
    logos: Vec<String>,
    styles: Vec<String>,
    css: Vec<String>,
}
fn parse_html(body: &str) -> Parsed {
    let doc = Html::parse_document(body);
    let meta = doc
        .select(&selector("meta[name='theme-color']"))
        .find_map(|e| e.value().attr("content"))
        .and_then(|v| css_color(v, "", 0));
    let name = doc
        .select(&selector("meta[property='og:site_name']"))
        .find_map(|e| e.value().attr("content"))
        .or_else(|| {
            doc.select(&selector("title"))
                .next()
                .and_then(|e| e.text().next())
        })
        .map(|s| clean_name(s, 100))
        .unwrap_or_default();
    let mut logos: Vec<String> = doc
        .select(&selector("img"))
        .filter_map(|e| {
            let v = e.value();
            let indicates_logo = std::iter::once(e)
                .chain(e.ancestors().take(3).filter_map(scraper::ElementRef::wrap))
                .any(|ancestor| {
                    let element = ancestor.value();
                    ["alt", "class", "id", "aria-label", "src"]
                        .iter()
                        .filter_map(|attr| element.attr(attr))
                        .any(|value| value.to_ascii_lowercase().contains("logo"))
                });
            if indicates_logo {
                v.attr("src")
                    .or_else(|| {
                        v.attr("srcset")
                            .and_then(|set| set.split(',').next())
                            .and_then(|first| first.split_whitespace().next())
                    })
                    .map(str::to_owned)
            } else {
                None
            }
        })
        .take(4)
        .collect();
    logos.extend(
        doc.select(&selector("link[rel~='icon'],link[rel='apple-touch-icon']"))
            .filter_map(|e| e.value().attr("href").map(str::to_owned))
            .take(4),
    );
    logos.push("/favicon.png".to_owned());
    logos.push("/favicon.ico".to_owned());
    logos.truncate(8);
    let css = doc
        .select(&selector("style"))
        .take(4)
        .map(|e| e.text().collect::<String>())
        .collect();
    let styles = doc
        .select(&selector("link[rel~='stylesheet']"))
        .filter_map(|e| e.value().attr("href").map(str::to_owned))
        .take(3)
        .collect();
    Parsed {
        name,
        primary: meta,
        logos,
        styles,
        css,
    }
}
fn css_color(value: &str, css: &str, depth: u8) -> Option<String> {
    if depth > 2 {
        return None;
    }
    let value = value.trim();
    if let Some(c) = hex_color(value) {
        return Some(c);
    }
    match value.to_ascii_lowercase().as_str() {
        "white" => return Some("#ffffff".into()),
        "black" => return Some("#000000".into()),
        "gray" | "grey" => return Some("#808080".into()),
        "navy" => return Some("#000080".into()),
        _ => {}
    }
    let rgb = Regex::new(
        r"(?i)^rgba?\(\s*(\d{1,3})[ ,]+(\d{1,3})[ ,]+(\d{1,3})(?:\s*[,/]\s*[^)]*)?\s*\)$",
    )
    .ok()?;
    if let Some(c) = rgb.captures(value) {
        let r: u8 = c[1].parse().ok()?;
        let g: u8 = c[2].parse().ok()?;
        let b: u8 = c[3].parse().ok()?;
        return Some(format!("#{r:02x}{g:02x}{b:02x}"));
    }
    let var = Regex::new(r"^var\(\s*(--[A-Za-z0-9_-]+)(?:\s*,[^)]*)?\s*\)$").ok()?;
    if let Some(c) = var.captures(value) {
        return find_decl(css, &regex::escape(&c[1])).and_then(|v| css_color(&v, css, depth + 1));
    }
    None
}
fn find_decl(css: &str, property: &str) -> Option<String> {
    let re = Regex::new(&format!(
        r"(?i)(?:^|[;{{])\s*{}\s*:\s*([^;}}]{{1,120}})",
        property
    ))
    .ok()?;
    re.captures(css).map(|c| c[1].trim().to_owned())
}
fn body_declarations(css: &str) -> Option<String> {
    let re = Regex::new(r"(?is)(?:^|[}])\s*(?:html\s*,\s*)?body\s*\{([^}]*)\}").ok()?;
    let mut first = None;
    for capture in re.captures_iter(css) {
        let body = capture[1].to_owned();
        if find_decl(&body, "background(?:-color)?").is_some() {
            return Some(body);
        }
        if first.is_none() {
            first = Some(body);
        }
    }
    first
}
fn brand_colors(css: &str, meta: Option<String>) -> (String, String, String) {
    let body = body_declarations(css).unwrap_or_default();
    let bg = find_decl(&body, "background(?:-color)?")
        .and_then(|v| css_color(&v, css, 0))
        .unwrap_or_else(|| "#101829".into());
    let fg = find_decl(&body, "color")
        .and_then(|v| css_color(&v, css, 0))
        .unwrap_or_else(|| {
            if bg.to_ascii_lowercase() > "#888888".to_string() {
                "#101820".into()
            } else {
                "#f5f8ff".into()
            }
        });
    let accent = {
        [
            "--brand-color",
            "--color-brand",
            "--primary-color",
            "--color-primary",
            "--accent-color",
            "--color-accent",
            "--link-color",
            "--color-link",
            "--color-blue",
            "--mint",
            "--signal",
        ]
        .into_iter()
        .find_map(|name| find_decl(css, name).and_then(|v| css_color(&v, css, 0)))
    }
    .or(meta)
    .unwrap_or_else(|| "#4d8cbb".into());
    (accent, bg, fg)
}
fn match_font(css: &str) -> Option<String> {
    let re = Regex::new(r"(?i)font-family\s*:\s*([^;}]{1,120})").ok()?;
    re.captures(css).map(|c| safe_font(&c[1]))
}
fn font_src(css: &str) -> Option<String> {
    let face = Regex::new(r"(?is)@font-face\s*\{([^}]{1,4096})\}").ok()?;
    let u =
        Regex::new(r#"(?i)url\(\s*['\"]?([^)'\"\s]+\.woff2(?:\?[^)'\"\s]*)?)['\"]?\s*\)"#).ok()?;
    face.captures_iter(css)
        .find_map(|c| u.captures(&c[1]).map(|v| v[1].to_owned()))
}
async fn scan(
    State(s): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Json(input): Json<ScanRequest>,
) -> Result<Json<ScanResult>, Error> {
    validate_csrf(&session, &headers).await?;
    require_owner(&session).await?;
    tokio::time::timeout(Duration::from_secs(30), scan_inner(s, input))
        .await
        .map_err(|_| bad("branding_scan_timeout"))?
}
async fn scan_inner(s: AppState, input: ScanRequest) -> Result<Json<ScanResult>, Error> {
    if input.url.len() > 2048 {
        return Err(bad("branding_unsafe_url"));
    }
    let input = Url::parse(input.url.trim()).map_err(|_| bad("branding_unsafe_url"))?;
    let (url, body) = fetch(&input, PAGE_LIMIT).await?;
    let parsed = parse_html(&String::from_utf8_lossy(&body));
    let mut sheets: Vec<(Url, String)> = parsed.css.into_iter().map(|x| (url.clone(), x)).collect();
    let mut warnings = Vec::new();
    for href in parsed.styles {
        if let Ok(link) = url.join(&href) {
            if let Ok((base, data)) = fetch(&link, CSS_LIMIT).await {
                sheets.push((base, String::from_utf8_lossy(&data).into_owned()));
            }
        }
    }
    let css_combined = sheets
        .iter()
        .map(|(_, sheet)| sheet.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let has_theme_color = parsed.primary.is_some();
    let (primary, background, text) = brand_colors(&css_combined, parsed.primary);
    if body_declarations(&css_combined)
        .and_then(|body| find_decl(&body, "background(?:-color)?"))
        .and_then(|value| css_color(&value, &css_combined, 0))
        .is_none()
    {
        warnings
            .push("The website background could not be detected; a default was used.".to_owned());
    }
    if !has_theme_color && primary == "#4d8cbb" {
        warnings.push("The website accent could not be detected; a default was used.".to_owned());
    }
    let family = sheets
        .iter()
        .find_map(|(_, s)| match_font(s))
        .unwrap_or_else(|| "sans-serif".into());
    let mut logo = None;
    let mut mime = None;
    for src in parsed.logos {
        if let Ok(link) = url.join(&src) {
            if let Ok((_, data)) = fetch(&link, ASSET_LIMIT).await {
                if let Some(kind) = raster(&data) {
                    mime = Some(kind.to_string());
                    logo = Some(data);
                    break;
                } else if let Some(png) = ico_png(&data) {
                    mime = Some("image/png".to_owned());
                    logo = Some(png.to_vec());
                    break;
                }
            }
        }
    }
    if logo.is_none() {
        warnings.push("No supported raster logo was found.".to_owned());
    }
    let mut font = None;
    for (base, css) in &sheets {
        if let Some(src) = font_src(css) {
            if let Ok(link) = base.join(&src) {
                if let Ok((_, data)) = fetch(&link, ASSET_LIMIT).await {
                    if woff2(&data) {
                        font = Some(data);
                        break;
                    }
                }
            }
        }
    }
    if font.is_none() {
        warnings.push(
            "The website's font file was unavailable; a local fallback will be used.".to_owned(),
        );
    }
    let mut public_url = url.clone();
    public_url.set_path("/");
    public_url.set_query(None);
    public_url.set_fragment(None);
    let name = if parsed.name.is_empty() {
        url.host_str().unwrap_or("Website").to_owned()
    } else {
        parsed.name
    };
    let id = Uuid::new_v4().to_string();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    sqlx::query("DELETE FROM custom_brand_drafts WHERE expires_at<=?")
        .bind(now)
        .execute(&s.database)
        .await
        .map_err(|_| unavailable())?;
    sqlx::query("DELETE FROM custom_brand_drafts WHERE id IN (SELECT id FROM custom_brand_drafts ORDER BY expires_at DESC LIMIT -1 OFFSET 4)").execute(&s.database).await.map_err(|_|unavailable())?;
    sqlx::query("INSERT INTO custom_brand_drafts(id,expires_at,source_url,site_name,primary_color,background_color,text_color,font_family,logo,logo_mime,font) VALUES(?,?,?,?,?,?,?,?,?,?,?)").bind(&id).bind(now+DRAFT_TTL).bind(public_url.as_str()).bind(&name).bind(&primary).bind(&background).bind(&text).bind(&family).bind(&logo).bind(&mime).bind(&font).execute(&s.database).await.map_err(|_|unavailable())?;
    Ok(Json(ScanResult {
        logo_url: logo.map(|_| format!("/api/branding/preview/{id}/logo")),
        font_url: font.map(|_| format!("/api/branding/preview/{id}/font")),
        scan_id: id,
        source_url: public_url.to_string(),
        site_name: name,
        primary_color: primary,
        background_color: background,
        text_color: text,
        font_family: family,
        warnings,
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_non_public_addresses() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "2001:db8::1",
        ] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_ip("8.8.8.8".parse().unwrap()));
        assert!(public_ip("2606:4700:4700::1111".parse().unwrap()));
    }
    #[test]
    fn detects_html_without_executing() {
        let p = parse_html(
            r##"<title>Example</title><meta name="theme-color" content="#abc"><img class="logo" src="/logo.png"><link rel="stylesheet" href="/main.css">"##,
        );
        assert_eq!(p.primary.as_deref(), Some("#aabbcc"));
        assert_eq!(p.logos.first().map(String::as_str), Some("/logo.png"));
        assert_eq!(p.styles.len(), 1);
    }
    #[test]
    fn detects_logo_label_on_parent_and_srcset() {
        let p = parse_html(
            r#"<a class="site-logo"><picture><img srcset="/brand.png 1x, /brand-large.png 2x"></picture></a>"#,
        );
        assert_eq!(p.logos.first().map(String::as_str), Some("/brand.png"));
    }
    #[test]
    fn extracts_brand_variables_and_rgb() {
        let css = ":root{--color-primary: #17a; --surface: rgb(242, 242, 235); --ink: #123456} body { background-color: var(--surface); color: var(--ink) } .decoy { color: #ff0000 }";
        let (a, b, c) = brand_colors(css, None);
        assert_eq!(a, "#1177aa");
        assert_eq!(b, "#f2f2eb");
        assert_eq!(c, "#123456");
    }
    #[test]
    fn prefers_a_brand_accent_over_browser_theme_color() {
        let css = ":root{--bg:#111312;--ink:#f2f2eb;--mint:#8be3bc}body{background:var(--bg);color:var(--ink)}";
        let (accent, background, foreground) = brand_colors(css, Some("#111312".into()));
        assert_eq!(
            (accent.as_str(), background.as_str(), foreground.as_str()),
            ("#8be3bc", "#111312", "#f2f2eb")
        );
    }
    #[test]
    fn handles_body_resets_and_named_colors() {
        let css = ":root{--color-blue:#3776ab}body{text-rendering:optimizeSpeed}html{background:#222}body{color:#444;background-color:white}";
        let (accent, background, foreground) = brand_colors(css, None);
        assert_eq!(
            (accent.as_str(), background.as_str(), foreground.as_str()),
            ("#3776ab", "#ffffff", "#444444")
        );
    }
    #[test]
    fn extracts_woff() {
        assert_eq!(
            font_src("@font-face{font-family: X;src:url('/font.woff2') format('woff2')}")
                .as_deref(),
            Some("/font.woff2")
        );
        assert!(!woff2(b"wOF2junk"));
    }
    async fn fixture_state() -> AppState {
        use std::sync::Arc;
        use tokio::sync::Mutex;
        let database = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!().run(&database).await.unwrap();
        AppState {
            database,
            redis: None,
            routeros: None,
            owner_email: "owner@example.test".into(),
            owner_security: None,
            openvpn_public_host: "vpn.example.test".into(),
            profile_vault: None,
            device_backend: None,
            openvpn_setup: None,
            setup_token: Arc::new(Mutex::new(None)),
            account_lifecycle_lock: Arc::new(Mutex::new(())),
            routeros_setup_lock: Arc::new(Mutex::new(())),
            readiness: Arc::new(Mutex::new(None)),
            dummy_password_hash: String::new(),
            telegram: Arc::new(crate::telegram_notifications::Notifications::disabled()),
            api_access: Arc::new(crate::management_api::ApiAccess::default()),
        }
    }
    async fn fixture_session(role: &str) -> Session {
        let session = Session::new(
            None,
            std::sync::Arc::new(tower_sessions::MemoryStore::default()),
            None,
        );
        session
            .insert(crate::SESSION_USER_ID, "fixture@example.test")
            .await
            .unwrap();
        session.insert(crate::SESSION_ROLE, role).await.unwrap();
        session
            .insert(crate::SESSION_CSRF, "fixture-csrf")
            .await
            .unwrap();
        session
    }
    fn fixture_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            crate::CSRF_HEADER,
            axum::http::HeaderValue::from_static("fixture-csrf"),
        );
        h
    }
    #[tokio::test]
    async fn apply_requires_owner_and_csrf_and_persists() {
        let s = fixture_state().await;
        let id = Uuid::new_v4().to_string();
        let future = time::OffsetDateTime::now_utc().unix_timestamp() + 60;
        sqlx::query("INSERT INTO custom_brand_drafts(id,expires_at,source_url,site_name,primary_color,background_color,text_color,font_family,logo,logo_mime) VALUES(?,?,?,?,?,?,?,?,?,?)").bind(&id).bind(future).bind("https://example.test/").bind("Example").bind("#112233").bind("#eeeeee").bind("#111111").bind("Arial").bind(vec![1u8,2,3]).bind("image/png").execute(&s.database).await.unwrap();
        let denied = apply(
            State(s.clone()),
            fixture_session("viewer").await,
            fixture_headers(),
            Json(ApplyRequest {
                scan_id: id.clone(),
            }),
        )
        .await;
        assert!(matches!(denied, Err((StatusCode::FORBIDDEN, _))));
        let denied = apply(
            State(s.clone()),
            fixture_session("owner").await,
            HeaderMap::new(),
            Json(ApplyRequest {
                scan_id: id.clone(),
            }),
        )
        .await;
        assert!(matches!(denied, Err((StatusCode::FORBIDDEN, _))));
        let result = apply(
            State(s.clone()),
            fixture_session("owner").await,
            fixture_headers(),
            Json(ApplyRequest {
                scan_id: id.clone(),
            }),
        )
        .await
        .ok()
        .unwrap()
        .0;
        assert!(result.enabled);
        assert_eq!(result.site_name, "Example");
        assert_eq!(result.logo_url.as_deref(), Some("/api/branding/logo"));
        assert_eq!(
            read(State(s.clone())).await.ok().unwrap().0.revision,
            result.revision
        );
        sqlx::query("UPDATE custom_brand_drafts SET expires_at=0 WHERE id=?")
            .bind(&id)
            .execute(&s.database)
            .await
            .unwrap();
        let expired = apply(
            State(s),
            fixture_session("owner").await,
            fixture_headers(),
            Json(ApplyRequest { scan_id: id }),
        )
        .await;
        assert!(matches!(expired, Err((StatusCode::BAD_REQUEST, _))));
    }
    #[tokio::test]
    async fn rejects_private_url_before_fetch() {
        for raw in [
            "http://127.0.0.1/",
            "http://169.254.169.254/",
            "http://localhost/",
            "ftp://example.com/",
        ] {
            let result = fetch(&Url::parse(raw).unwrap(), 100).await;
            assert!(result.is_err(), "{raw}");
        }
    }
}

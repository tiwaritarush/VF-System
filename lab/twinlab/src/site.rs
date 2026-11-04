//! The twin's public surface: what a real SaaS app has around its API (marketing pages, a help center, a
//! blog, static assets, locale bundles, an OpenAPI document, robots.txt, a sitemap) and three subdomains
//! (`status.`, `admin.`, `docs.` under `twin.localhost`). It's the **same on both twins**: no scenario lives
//! here. Recon has to find the API through it, and ranking has to push it down.

use axum::Router;
use axum::extract::{Path, Request};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;

/// Help-center articles: `/help/<slug>`.
pub const HELP: &[&str] = &[
    "getting-started",
    "invoices",
    "projects",
    "api-keys",
    "webhooks",
    "sso",
    "billing",
    "exports",
    "notifications",
    "roles",
    "security",
    "data-retention",
    "integrations",
    "mobile",
    "keyboard-shortcuts",
    "troubleshooting",
    "rate-limits",
    "glossary",
    "accessibility",
    "contact",
    "audit-log",
    "teams",
    "custom-fields",
    "tags",
    "search",
    "dashboards",
    "reports",
    "currencies",
    "taxes",
    "payments",
    "refunds",
    "recurring-invoices",
    "email-templates",
    "branding",
    "domains",
    "two-factor",
    "sessions",
    "password-policy",
    "deleting-your-account",
    "status-page",
];

/// Blog posts: `/blog/<slug>`.
pub const BLOG: &[&str] = &[
    "introducing-twinbill",
    "faster-exports",
    "api-v2",
    "webhooks-are-here",
    "sso-for-everyone",
    "dark-mode",
    "new-pricing",
    "security-update-2026",
    "mobile-app",
    "recurring-invoices",
    "custom-domains",
    "audit-logs",
    "eu-data-residency",
    "team-workspaces",
    "keyboard-first",
    "status-page",
    "two-factor-by-default",
    "tax-engine",
    "year-in-review",
    "roadmap",
];

/// Locale bundles: `/static/i18n/<locale>.json`.
pub const LOCALES: &[&str] = &["en", "de", "fr", "es", "ja", "pt-br"];

/// Top-level pages.
pub const PAGES: &[&str] = &[
    "/",
    "/pricing",
    "/about",
    "/careers",
    "/security",
    "/login",
    "/app/",
    "/help",
    "/blog",
    "/changelog",
    "/legal/terms",
    "/legal/privacy",
];

fn html(title: &str, body: &str) -> Response {
    let page = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title} · TwinBill</title>\
         <link rel=\"stylesheet\" href=\"/static/styles.css\"><link rel=\"icon\" href=\"/favicon.ico\"></head>\
         <body><nav><a href=\"/\"><img src=\"/static/logo.svg\" alt=\"\">TwinBill</a> <a href=\"/pricing\">Pricing</a> <a href=\"/help\">Help</a> \
         <a href=\"/blog\">Blog</a> <a href=\"/login\">Sign in</a></nav><main>{body}</main>\
         <footer><a href=\"/about\">About</a> <a href=\"/careers\">Careers</a> <a href=\"/security\">Security</a> \
         <a href=\"/changelog\">Changelog</a> <a href=\"/legal/terms\">Terms</a> <a href=\"/legal/privacy\">Privacy</a> \
         <a href=\"http://status.twin.localhost:{{port}}/\">Status</a> <a href=\"http://docs.twin.localhost:{{port}}/\">Developers</a></footer>\
         </body></html>"
    );
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], page).into_response()
}

fn title_of(slug: &str) -> String {
    let s = slug.replace('-', " ");
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

async fn home() -> Response {
    let mut r = html(
        "Invoicing for teams",
        "<h1>Invoicing for teams</h1><p>Send invoices, track projects, get paid.</p>\
         <a href=\"/app/\">Open the app</a> <a href=\"/app/activity.html\">Activity</a> \
         <a href=\"/docs/roles\">Roles</a><script src=\"/static/main.js\"></script><script src=\"/static/app.js\"></script>",
    );
    // The app's API is also served from api.twin.localhost; a CSP that lists it is how a crawler learns that.
    r.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; connect-src 'self' http://api.twin.localhost:{port}".parse().unwrap(),
    );
    r
}

async fn page(uri: axum::http::Uri) -> Response {
    let path = uri.path();
    match path {
        "/login" => html(
            "Sign in",
            "<h1>Sign in</h1><form method=\"post\" action=\"/auth/login\"><input name=\"username\">\
             <input name=\"password\" type=\"password\"><button>Sign in</button></form>\
             <form method=\"post\" action=\"/auth/magic-link\"><input name=\"email\"><button>Email me a link</button></form>",
        ),
        "/app/" => html("App", "<div id=\"app\"></div><script src=\"/static/main.js\"></script>"),
        "/help" => {
            let links: String =
                HELP.iter().map(|s| format!("<li><a href=\"/help/{s}\">{}</a></li>", title_of(s))).collect();
            html("Help center", &format!("<h1>Help center</h1><ul>{links}</ul>"))
        }
        "/blog" => {
            let links: String =
                BLOG.iter().map(|s| format!("<li><a href=\"/blog/{s}\">{}</a></li>", title_of(s))).collect();
            html("Blog", &format!("<h1>Blog</h1><ul>{links}</ul>"))
        }
        p => html(&title_of(p.trim_start_matches('/').rsplit('/').next().unwrap_or("")), "<p>Lorem ipsum.</p>"),
    }
}

async fn help(Path(slug): Path<String>) -> Response {
    if !HELP.contains(&slug.as_str()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let extra = match slug.as_str() {
        "api-keys" => {
            "<p>Create keys under Settings → API keys, or with the <a href=\"http://docs.twin.localhost:{port}/\">API</a>.</p>"
        }
        "exports" => "<p>Admins can export every project as JSON from Settings → Export.</p>",
        _ => "",
    };
    html(&title_of(&slug), &format!("<h1>{}</h1><p>How to use {}.</p>{extra}", title_of(&slug), slug.replace('-', " ")))
}

async fn blog(Path(slug): Path<String>) -> Response {
    if !BLOG.contains(&slug.as_str()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    html(&title_of(&slug), &format!("<article><h1>{}</h1><p>News from the team.</p></article>", title_of(&slug)))
}

async fn locale(Path(file): Path<String>) -> Response {
    let Some(l) = file.strip_suffix(".json").filter(|l| LOCALES.contains(l)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        [(header::CONTENT_TYPE, "application/json")],
        format!("{{\"locale\":\"{l}\",\"invoice\":\"Invoice\",\"project\":\"Project\"}}"),
    )
        .into_response()
}

fn text(ct: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, ct)], body).into_response()
}

async fn robots() -> Response {
    text(
        "text/plain",
        "User-agent: *\nDisallow: /lab/\nDisallow: /api/v1/export/\nDisallow: /app/\nSitemap: /sitemap.xml\n",
    )
}

async fn sitemap() -> Response {
    let mut urls: Vec<String> = PAGES.iter().map(|p| p.to_string()).collect();
    urls.extend(HELP.iter().map(|s| format!("/help/{s}")));
    urls.extend(BLOG.iter().map(|s| format!("/blog/{s}")));
    let body: String = urls.iter().map(|u| format!("<url><loc>{u}</loc></url>")).collect();
    (
        [(header::CONTENT_TYPE, "application/xml")],
        format!("<?xml version=\"1.0\"?><urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">{body}</urlset>"),
    )
        .into_response()
}

async fn security_txt() -> Response {
    text("text/plain", "Contact: mailto:security@twin.localhost\nPolicy: /security\n")
}

async fn styles() -> Response {
    text("text/css", "body{font-family:system-ui;margin:2rem}nav a,footer a{margin-right:1rem}")
}

async fn logo() -> Response {
    text(
        "image/svg+xml",
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"16\" height=\"16\"><rect width=\"16\" height=\"16\"/></svg>",
    )
}

async fn main_js() -> Response {
    text("application/javascript", include_str!("../static/main.js"))
}

async fn admin_js() -> Response {
    text("application/javascript", include_str!("../static/admin.js"))
}

async fn openapi() -> Response {
    text("application/json", include_str!("../static/openapi.json"))
}

/// The subdomains: `status.`, `admin.` and `docs.` serve their own front page; `api.` is the API.
pub async fn hosts(req: Request, next: Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    let port = host.rsplit_once(':').map(|(_, p)| p.to_string()).unwrap_or_else(|| "80".into());
    let name = host.split(':').next().unwrap_or("").to_string();
    let path = req.uri().path().to_string();
    let special = match (name.as_str(), path.as_str()) {
        ("status.twin.localhost", "/") => {
            Some(html("Status", "<h1>All systems operational</h1><p><a href=\"/status.json\">JSON</a></p>"))
        }
        ("status.twin.localhost", "/status.json") => {
            Some(text("application/json", "{\"status\":\"ok\",\"components\":[\"api\",\"web\",\"email\"]}"))
        }
        ("admin.twin.localhost", "/") => Some(html(
            "Admin console",
            "<h1>Admin console</h1><p>Sign in with an admin account.</p><script src=\"/static/admin.js\"></script>",
        )),
        ("docs.twin.localhost", "/") => Some(html(
            "Developers",
            "<h1>TwinBill API</h1><p>The <a href=\"/openapi.json\">OpenAPI document</a> covers API v2. \
             See <a href=\"/docs/roles\">roles</a> for what each role may do.</p>",
        )),
        _ => None,
    };
    let resp = match special {
        Some(r) => r,
        None => next.run(req).await,
    };
    // Pages carry links to the other hosts with this server's port.
    let is_text = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("text/html") || ct.starts_with("application/javascript"));
    let csp = resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.replace("{port}", &port));
    if !is_text && csp.is_none() {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    if let Some(c) = csp {
        parts.headers.insert(header::CONTENT_SECURITY_POLICY, c.parse().unwrap());
    }
    let bytes = axum::body::to_bytes(body, 8 * 1024 * 1024).await.unwrap_or_default();
    let body = String::from_utf8_lossy(&bytes).replace("{port}", &port);
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, axum::body::Body::from(body))
}

pub fn routes<S: Clone + Send + Sync + 'static>() -> Router<S> {
    let mut r = Router::new()
        .route("/", get(home))
        .route("/help/{slug}", get(help))
        .route("/blog/{slug}", get(blog))
        .route("/static/i18n/{file}", get(locale))
        .route("/static/main.js", get(main_js))
        .route("/static/admin.js", get(admin_js))
        .route("/static/styles.css", get(styles))
        .route("/static/logo.svg", get(logo))
        .route("/favicon.ico", get(logo))
        .route("/robots.txt", get(robots))
        .route("/sitemap.xml", get(sitemap))
        .route("/openapi.json", get(openapi))
        .route("/.well-known/security.txt", get(security_txt));
    for p in PAGES.iter().filter(|p| **p != "/") {
        r = r.route(p, get(page));
    }
    r
}

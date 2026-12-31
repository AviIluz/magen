package proxy

import (
	"fmt"
	"html"

	"magen-v1-core/internal/filter"
)

// RenderBlockPageHTML builds a self-contained, zero-CDN RTL Hebrew HTML block page.
func RenderBlockPageHTML(dec filter.Decision, uiPort int) string {
	domain := html.EscapeString(dec.Domain)
	cat := html.EscapeString(dec.CategoryLabel)
	if cat == "" {
		cat = "חסום"
	}
	reason := html.EscapeString(dec.Reason)
	if reason == "" {
		reason = "הגישה לאתר זה נחסמה לפי מדיניות מגן."
	}
	dashboardURL := fmt.Sprintf("http://127.0.0.1:%d/", uiPort)

	return fmt.Sprintf(`<!doctype html>
<html lang="he" dir="rtl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>האתר נחסם — מגן</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      font-family: "Segoe UI", Tahoma, Arial, sans-serif;
      background: linear-gradient(160deg, #0f172a 0%%, #1e293b 100%%);
      color: #f8fafc; padding: 24px;
    }
    .card {
      width: 100%%; max-width: 520px; background: #ffffff; color: #0f172a;
      border-radius: 18px; padding: 32px 28px;
      box-shadow: 0 24px 48px rgba(0, 0, 0, 0.35);
      border-top: 6px solid #dc2626;
    }
    .badge {
      display: inline-block; background: #fee2e2; color: #991b1b;
      padding: 4px 12px; border-radius: 999px; font-size: 13px; font-weight: 700;
      margin-bottom: 14px;
    }
    h1 { margin: 0 0 8px; font-size: 26px; color: #0f172a; }
    .domain {
      font-family: Consolas, monospace; direction: ltr; text-align: left;
      background: #f1f5f9; padding: 10px 14px; border-radius: 10px;
      color: #334155; font-size: 15px; margin: 16px 0; word-break: break-all;
    }
    .reason {
      background: #fff7ed; border-right: 4px solid #f97316;
      padding: 12px 14px; border-radius: 8px; color: #7c2d12; font-size: 14px; line-height: 1.5;
    }
    .meta { margin-top: 18px; font-size: 13px; color: #64748b; }
    .actions { margin-top: 22px; display: flex; gap: 10px; flex-wrap: wrap; }
    a.btn {
      text-decoration: none; background: #0f172a; color: #ffffff;
      padding: 10px 18px; border-radius: 10px; font-size: 14px; font-weight: 600;
    }
    a.btn.secondary { background: #e2e8f0; color: #0f172a; }
  </style>
</head>
<body>
  <main class="card">
    <div class="badge">🛡️ מגן — סינון מקומי</div>
    <h1>הגישה לאתר נחסמה</h1>
    <div class="domain">%s</div>
    <p><strong>קטגוריה:</strong> %s</p>
    <div class="reason">%s</div>
    <div class="actions">
      <a class="btn" href="%s">פתיחת לוח הבקרה של מגן</a>
      <a class="btn secondary" href="javascript:history.back()">חזרה אחורה</a>
    </div>
    <p class="meta">הכול פועל מקומית על המחשב שלך — ללא שרת, ללא חשבון וללא מעקב.</p>
  </main>
</body>
</html>`, domain, cat, reason, dashboardURL)
}

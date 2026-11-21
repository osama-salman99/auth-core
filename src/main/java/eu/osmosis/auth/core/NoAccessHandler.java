package eu.osmosis.auth.core;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.access.AccessDeniedHandlerImpl;
import org.springframework.web.util.HtmlUtils;

/**
 * What a signed-in user sees when the wall says no. Someone holding no privilege of this service at all
 * gets the "no access" page (or {@code {"error":"no access"}}), with a way on to the apps they can open and
 * a sign-out button so they can switch accounts — never a trip to the login, which would only send them straight back here. Someone who can
 * use the service but not this endpoint gets a plain 403. A refused form token is left to Spring.
 */
final class NoAccessHandler implements AccessDeniedHandler {

    private final AccessDeniedHandler fallback = new AccessDeniedHandlerImpl();
    private final String service;
    private final String appName;
    private final String authUrl;
    private final String appsUrl;

    NoAccessHandler(String service, String appName, String authUrl, String appsUrl) {
        this.service = service;
        this.appName = appName;
        this.authUrl = authUrl;
        this.appsUrl = appsUrl;
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException e)
            throws IOException, ServletException {
        if (!(e instanceof AuthorizationDeniedException) || response.isCommitted()) {
            fallback.handle(request, response, e);
            return;
        }
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        boolean noAccess = !Privileges.has(auth, service + ":*");
        boolean html = wantsHtml(request);
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setHeader("Cache-Control", "no-store");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        if (noAccess && html) {
            response.setContentType("text/html;charset=UTF-8");
            response.getWriter().write(page(SsoSecurityConfig.currentUrl(request)));
        } else if (html) {
            response.setContentType("text/plain;charset=UTF-8");
            response.getWriter().write("Not allowed.\n");
        } else {
            response.setContentType("application/json");
            response.getWriter().write(noAccess ? "{\"error\":\"no access\"}" : "{\"error\":\"forbidden\"}");
        }
    }

    private static boolean wantsHtml(HttpServletRequest request) {
        String accept = request.getHeader("Accept");
        return accept != null && accept.toLowerCase(Locale.ROOT).contains("text/html");
    }

    String page(String here) {
        String signOut = authUrl + "logout?next=" + URLEncoder.encode(here, StandardCharsets.UTF_8);
        String name = HtmlUtils.htmlEscape(appName);
        return """
                <!doctype html>
                <html lang="en">
                <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
                <meta name="color-scheme" content="light dark">
                <title>%1$s</title>
                <link rel="icon" href="/favicon.svg" type="image/svg+xml">
                <link rel="stylesheet" href="/brand.css">
                <style>
                :root{--bg:#f2f2f7;--card:rgba(255,255,255,.72);--line:rgba(0,0,0,.08);--text:#1c1c1e;
                  --muted:#5b5b60;--accent:var(--brand-ink,#3a6df0)}
                @media (prefers-color-scheme:dark){:root{--bg:#0b0b0f;--card:rgba(28,28,32,.72);
                  --line:rgba(255,255,255,.1);--text:#f2f2f7;--muted:#a1a1a8}}
                *{box-sizing:border-box}
                html,body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);
                  font:17px/1.4 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif}
                main{min-height:100vh;display:flex;align-items:center;justify-content:center;
                  padding:24px 16px calc(24px + env(safe-area-inset-bottom))}
                .card{width:100%%;max-width:360px;display:flex;flex-direction:column;align-items:center;gap:16px;
                  padding:32px 24px;border-radius:24px;background:var(--card);border:1px solid var(--line);
                  -webkit-backdrop-filter:blur(20px);backdrop-filter:blur(20px);text-align:center}
                .icon{width:64px;height:64px;border-radius:16px}
                h1{margin:0;font-size:24px;font-weight:650}
                p{margin:0;font-size:17px;color:var(--muted)}
                .lock{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;
                  border:1px solid var(--line);font-size:16px;color:var(--muted)}
                .lock svg{width:16px;height:16px}
                .actions{display:flex;flex-direction:column;gap:12px;width:100%%}
                a.btn{display:inline-flex;align-items:center;justify-content:center;min-height:48px;padding:0 24px;
                  border-radius:14px;border:1.5px solid var(--accent);background:transparent;color:var(--accent);
                  font-size:17px;font-weight:600;text-decoration:none;transition:background .12s,transform .12s}
                a.btn:active{background:var(--line);transform:scale(.98)}
                @media (hover:hover) and (pointer:fine){a.btn:hover{background:var(--line)}}
                </style>
                </head>
                <body ontouchstart="">
                <main>
                <div class="card">
                <img class="icon" src="/favicon.svg" alt="" onerror="this.remove()">
                <h1>%1$s</h1>
                <span class="lock"><svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M5 7V5a3 3 0 0 1 6 0v2h1v7H4V7h1zm1.5 0h3V5a1.5 1.5 0 0 0-3 0v2z"/></svg>No access</span>
                <p>Ask the owner for access.</p>
                <div class="actions">
                <a class="btn" href="%3$s">Open my apps</a>
                <a class="btn" href="%2$s">Sign out</a>
                </div>
                </div>
                </main>
                </body>
                </html>
                """.formatted(name, HtmlUtils.htmlEscape(signOut), HtmlUtils.htmlEscape(appsUrl));
    }
}

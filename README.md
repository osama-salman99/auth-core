# auth-core

The shared SSO login wall for every `*.example.test` service. Put it on the classpath and the
service is behind the fleet login — no code, no configuration.

It exists because the wall used to live inside **crawler-core**, so anything that wanted the login
had to pull in the whole crawler toolkit (HTTP fetcher, ntfy client, REST client, shared UI assets)
even when it was not a crawler. crawler-core now depends on auth-core instead, so crawlers are
unchanged and non-crawlers take the wall on its own.

## What it does

* `SsoSecurityConfig` — the wall. **Default-DENY**: every path needs a login unless it is opted out.
  Unauthenticated browsers are 302'd to the central login with a `?next` back to where they were.
* `SsoCookieAuthFilter` — authenticates a request carrying a valid shared `osmosis_sso` cookie.
  Stateless, so a login survives a restart and counts on every other example.test surface.
* `SsoCookie` — the cookie's wire format, mirrored byte-for-byte in osmosis-auth (Java),
  session-controller (Python) and vps-health (Go). `SsoCookieTest` pins a cross-language vector;
  **if that test fails, single sign-on is broken fleet-wide — do not update the expected value.**
* `ForwardedHeadersConfig` — makes the app see the browser's scheme/host, not Caddy's, so the
  `?next` round-trip stays on https.

No service here ever checks a password. Only **osmosis-auth** (auth.example.test) does that, and it
is what mints the cookie.

## Using it

Vendor it as a git submodule and include it as a Gradle subproject:

```bash
git submodule add git@github.com:osama-salman99/auth-core auth-core
```

```gradle
// settings.gradle
include ':auth-core'

// build.gradle
implementation project(':auth-core')
```

The consuming build supplies the `io.spring.dependency-management` plugin version, exactly as it
already does for crawler-core.

## Configuration

| Property | Default | Meaning |
|---|---|---|
| `osmosis.auth.public-paths` | *(empty)* | Comma-separated Ant patterns left **outside** the wall. `/**` makes the service fully public. |
| `osmosis.auth.csrf-ignore-patterns` | *(empty)* | Patterns exempt from CSRF (machine endpoints). |
| `osmosis.auth.domain` | `example.test` | The domain every service lives under. The login cookie is shared by every host under it, and the login is expected at `https://auth.<domain>/`. `localhost` or an IP address gets a cookie for that one host instead (browsers refuse anything else there), which every port on it still receives. |
| `osmosis.auth.url` | `https://auth.<domain>/` | Where the central login lives, when it is not at the address above — e.g. `http://localhost:8210/` for a local setup. |
| `osmosis.auth.username` | `osmosis` | The name a request with a valid cookie is signed in as. |
| `SSO_SIGNING_KEY` | *(empty)* | HMAC key for the cookie. Unset ⇒ no cookie ever validates. |

Every property can also be set as an environment variable: upper-case it and turn dots and dashes
into underscores (`OSMOSIS_AUTH_DOMAIN`, `OSMOSIS_AUTH_URL`). Running the services under another
domain takes only `OSMOSIS_AUTH_DOMAIN` plus the same `SSO_SIGNING_KEY` the login service uses.

Always public regardless: `/error`, `/actuator/**`, `/app.css`, `/app.js`, `/version`, the
favicons and `/brand.css` (the app's colour). `/actuator/**` must stay open — it is bound to a separate 127.0.0.1-only port, and the
vps-health deployer polls `/actuator/health` to decide whether to roll a release back.

**The old `crawler.security.public-paths` / `crawler.security.csrf-ignore-patterns` spellings still
work**, so the seven crawlers needed no config change when the wall moved. `LegacyCrawlerPropertiesTest`
guards that.

### A trap worth knowing

`osmosis.auth.url` is the login **page**, served at the root of the auth host. `GET /login` is not
mapped there — it only accepts the form POST — so pointing this at `…/login` yields a 405 error page
instead of a login form. That is a bug session.example.test actually shipped. The value is
normalised to end in `/`, and `SsoRedirectSchemeTest` pins the shape of the URL the wall builds.

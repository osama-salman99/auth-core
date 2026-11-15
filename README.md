# auth-core

The shared SSO login wall for every `*.example.test` service. Put it on the classpath, name the
service, and say on every endpoint who may use it: the owner, a guest holding a privilege, or anyone.

It exists because the wall used to live inside **crawler-core**, so anything that wanted the login
had to pull in the whole crawler toolkit (HTTP fetcher, ntfy client, REST client, shared UI assets)
even when it was not a crawler. crawler-core now depends on auth-core instead, so crawlers are
unchanged and non-crawlers take the wall on its own.

## What it does

* `SsoSecurityConfig` — the wall. **Default-DENY**: every endpoint says who may use it, and
  anything else needs a privilege of this service. Unauthenticated browsers are 302'd to the central
  login with a `?next` back to where they were.
* `SsoCookieAuthFilter` — authenticates a request carrying a valid shared `osmosis_sso` cookie.
  Stateless, so a login survives a restart and counts on every other example.test surface. The
  owner's cookie (v1) is decided on the spot; anyone else's (v2) signs them in under their own name.
* `PrivilegeLookup` — asks osmosis-auth what a guest holds (see *Guests* below).
* `RequiresPrivilege`, `PublicEndpoint`, `Privileges`, `AccessRecheck` — the API a service uses.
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

## What a service must do

1. **Name itself**: `osmosis.auth.service: home-control` (lower-case letters, digits, dashes). Every
   privilege of the service starts with it. Missing or malformed, the service refuses to start.
2. **Say on every endpoint who may use it.** Each controller method, or its class, carries exactly one of:
   * `@RequiresPrivilege("home-control:lights")` — needs that privilege. Several values mean *any one of
     them*. `"home-control:*"` means *any privilege of this service*.
   * `@PublicEndpoint` — open to anyone, signed in or not.

   A method's own annotation wins over its class's. A method with neither, with both, or naming a
   privilege of another service stops the service from starting (see *The start-up check*).
3. **Do not component-scan `eu.osmosis.auth.core`.** The auto-configuration sets it up; scanning it
   too registers its beans a second time, ahead of Spring Boot's own, and hides ordering bugs.
4. **Check privileges, never "signed in".** A guest is now a signed-in user, so
   `isAuthenticated()`, `getUserPrincipal() != null` or "not `anonymousUser`" no longer mean "the
   owner". Use `Privileges.has("home-control:lights")` (or `hasRole("ADMIN")`, which only the owner has).

```java
@RestController
@RequiresPrivilege("home-control:view")          // the default for every method below
class LightsController {
    @GetMapping("/api/lights") List<Light> list() { … }                   // home-control:view
    @RequiresPrivilege({"home-control:lights", "home-control:admin"})
    @PostMapping("/api/lights/{id}") void set(…) { … }                     // either one
    @PublicEndpoint
    @GetMapping("/api/status") Status status() { … }                       // anyone
}
```

### Who holds what

* **The owner** (`osmosis.auth.username`, `osmosis` by default) holds every privilege (`*`) and is
  the only one with `ROLE_ADMIN`. Their cookie is checked locally; osmosis-auth is never asked.
* **Anyone else** with a valid cookie holds what osmosis-auth says, asked the first time an endpoint
  needs it. A guest never holds `*`, a wildcard or `ROLE_ADMIN`, whatever the answer says.
* Matching: `*` holds everything; a required `x:*` is met by any held `x:…`; anything else must match exactly.

`Privileges.current()` gives the current user's privileges, `Privileges.has(p)` checks one.
`GET /osmosis/me` answers `{"user","owner","privileges"}` with only this service's privileges (or `["*"]`
for the owner), never cached; it needs any privilege of this service, so a page can ask what to show.

### What "public" means

* For a **controller method**, its annotation decides, and nothing else. `osmosis.auth.public-paths`
  never opens a method that asks for a privilege — even `public-paths: /**` (home-app) leaves
  `@RequiresPrivilege` methods walled.
* For **everything else** — static files, view controllers, the error page, URLs nothing answers — the
  built-in public list and `osmosis.auth.public-paths` decide; anything not on them needs any privilege
  of this service (`<service>:*`).
* version-core's `/version` endpoint is public; auth-core's own `/osmosis/me` needs `<service>:*`.
  Spring's own controllers (the error page) need no annotation.

### When someone is refused

* Not signed in: a browser is sent to the central login, as before.
* Signed in but holding **nothing** in this service: a "no access" page (403) naming the app, saying
  *Ask the owner for access.*, with a Sign out button (`https://auth.<domain>/logout?next=…`). A
  non-browser request gets `{"error":"no access"}`. Never the login, which would only send them back.
* Signed in, holding something here but not this: a plain 403 (`{"error":"forbidden"}` for an API).
* `osmosis.auth.app-name` sets the name on the page; unset, it is the service name in words.

### Guests and the lookup

A guest's privileges come from `GET http://127.0.0.1:8209/api/me` (`osmosis.auth.lookup-url`), the
loopback listener of osmosis-auth, with only the `osmosis_sso` cookie forwarded.

* Gives up after 0.5 s to connect and 1.5 s in all.
* An answer, a refusal (401) included, is reused for **15 seconds**. A revoked guest loses access
  within that time.
* If osmosis-auth fails or is slow, the last good answer is used if it is at most **5 minutes** old.
  With nothing to fall back on, the guest holds nothing.
* At most 1000 cookies are remembered, keyed by a hash of the cookie, and none past its expiry.
  The cookie itself is never logged.
* **The owner never depends on it**: with osmosis-auth down the owner gets in as usual.
* A cookie osmosis-auth no longer accepts (401) leaves the person signed in holding nothing, so they
  see the "no access" page rather than bouncing between the app and the login.

### Long streams

The wall checks a stream once, when it opens. A server-sent-events stream or anything else that stays
open must ask again every so often and close itself when the answer is no:

```java
if (!accessRecheck.stillHas(auth, "home-control:view")) emitter.complete();
```

`AccessRecheck.stillHas(auth, privilege)` is false once the cookie has expired, and for a guest it
asks the lookup again (so a revocation shows within 15 s). Keep the `Authentication` from the request
that opened the stream; the background thread sending the events has none of its own.

### The start-up check

Before the web server takes a request, every controller method is checked, and the service refuses to
start (non-zero exit, every offender listed) if any:

* has neither `@RequiresPrivilege` nor `@PublicEndpoint`, or has both;
* names a privilege that is not `<service>:<action>` (`<action>` lower-case, or `*`);
* or if any `RouterFunction` route exists (functional routes cannot carry the annotations).

It exists so a new endpoint cannot ship open, or ship closed to the wrong people, by being forgotten:
the mistake shows on the first local run, not in production. There is no setting to turn it off. A
handler that still slips past it (registered by hand after start-up) is refused at request time, even
to the owner.

## Configuration

| Property | Default | Meaning |
|---|---|---|
| `osmosis.auth.service` | *(required)* | This service's privilege prefix, e.g. `home-control`. |
| `osmosis.auth.public-paths` | *(empty)* | Comma-separated Ant patterns left **outside** the wall, for anything that is not a controller method (static files, mostly). Never opens a `@RequiresPrivilege` method. |
| `osmosis.auth.lookup-url` | `http://127.0.0.1:8209/api/me` | Where a guest's privileges are asked for. |
| `osmosis.auth.app-name` | the service name in words | The name on the "no access" page. |
| `osmosis.auth.csrf-ignore-patterns` | *(empty)* | Patterns exempt from CSRF (machine endpoints). |
| `osmosis.auth.domain` | `example.test` | The domain every service lives under. The login cookie is shared by every host under it, and the login is expected at `https://auth.<domain>/`. `localhost` or an IP address gets a cookie for that one host instead (browsers refuse anything else there), which every port on it still receives. |
| `osmosis.auth.url` | `https://auth.<domain>/` | Where the central login lives, when it is not at the address above — e.g. `http://localhost:8210/` for a local setup. |
| `osmosis.auth.username` | `osmosis` | The owner: the only name a v1 cookie is accepted for, and the only user with every privilege. |
| `SSO_SIGNING_KEY` | *(empty)* | HMAC key for the cookie. Unset ⇒ no cookie ever validates. |

Every property can also be set as an environment variable: upper-case it and turn dots and dashes
into underscores (`OSMOSIS_AUTH_DOMAIN`, `OSMOSIS_AUTH_URL`). Running the services under another
domain takes only `OSMOSIS_AUTH_DOMAIN` plus the same `SSO_SIGNING_KEY` the login service uses.

Always public for anything that is not a controller method: `/error`, `/actuator/**`, `/app.css`,
`/app.js`, `/version`, the favicons and `/brand.css` (the app's colour). `/actuator/**` must stay open — it is bound to a separate 127.0.0.1-only port, and the
deployer (Deploy, deploy.example.test) polls `/actuator/health` to decide whether to roll a release back.

**The old `crawler.security.public-paths` / `crawler.security.csrf-ignore-patterns` spellings still
work**, so the seven crawlers needed no config change when the wall moved. `LegacyCrawlerPropertiesTest`
guards that.

### A trap worth knowing

`osmosis.auth.url` is the login **page**, served at the root of the auth host. `GET /login` is not
mapped there — it only accepts the form POST — so pointing this at `…/login` yields a 405 error page
instead of a login form. That is a bug session.example.test actually shipped. The value is
normalised to end in `/`, and `SsoRedirectSchemeTest` pins the shape of the URL the wall builds.

### Kept for old callers

`SsoCookie.valid(...)` and the two-argument `SsoCookieAuthFilter(key, username)` still work and are
deprecated. `valid` checks a v1 signature and expiry only and says nothing about whose cookie it is;
use `SsoCookie.verify(...)`, which knows the owner and v2 cookies. The two-argument filter signs in the
owner only and lets no guest in. (The old filter signed in *any* v1-signed name as the admin; the new
one accepts a v1 cookie only on the owner's name.)

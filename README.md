# auth-core

The shared SSO login wall for a set of Spring Boot services under one domain, each behind a reverse
proxy. Put it on the classpath, name the service, and say on every endpoint who may use it: the owner,
a guest holding a privilege, or anyone.

## What it does

* `SsoSecurityConfig` — the wall. **Default-DENY**: every endpoint says who may use it, and
  anything else needs a privilege of this service. Unauthenticated browsers are 302'd to the central
  login with a `?next` back to where they were.
* `SsoCookieAuthFilter` — authenticates a request carrying the shared `osmosis_sso` cookie, once
  osmosis-auth vouches for it. A login survives a restart and counts on every other service under the domain.
* `PrivilegeLookup` — asks osmosis-auth who a cookie belongs to, whether that is the owner and what a
  guest holds, with a short cache (see *Who holds what* below).
* `RequiresPrivilege`, `PublicEndpoint`, `Privileges`, `AccessRecheck` — the API a service uses.
* `SsoCookie` — the cookie's wire format as osmosis-auth mints it. Services only read the name and
  expiry from it (`claim`); `mint`/`mintV2` exist for tests, and `SsoCookieTest` pins osmosis-auth's vector.
* `ForwardedHeadersConfig` — makes the app see the browser's scheme/host, not Caddy's, so the
  `?next` round-trip stays on https.

No service here ever checks a password. Only **osmosis-auth** (at `auth.<domain>`) does that, and it
is what mints the cookie.

## Using it

Vendor it as a git submodule and include it as a Gradle subproject:

```bash
git submodule add https://github.com/<owner>/auth-core auth-core
```

```gradle
// settings.gradle
include ':auth-core'

// build.gradle
implementation project(':auth-core')
```

The consuming build supplies the `io.spring.dependency-management` plugin version.

## Building it

auth-core is a library, not a service: there is nothing to start. To build it and run its tests on
its own you need Java 25 (Gradle fetches the rest through the wrapper):

```bash
git clone https://github.com/<owner>/auth-core
cd auth-core
./gradlew clean build --parallel
```

It is built against Spring Boot 4.2.0.

## What a service must do

1. **Name itself**: `osmosis.auth.service: notes` (lower-case letters, digits, dashes). Every
   privilege of the service starts with it. Missing or malformed, the service refuses to start.
2. **Say on every endpoint who may use it.** Each controller method, or its class, carries exactly one of:
   * `@RequiresPrivilege("notes:edit")` — needs that privilege. Several values mean *any one of
     them*. `"notes:*"` means *any privilege of this service*.
   * `@PublicEndpoint` — open to anyone, signed in or not.

   A method's own annotation wins over its class's. A method with neither, with both, or naming a
   privilege of another service stops the service from starting (see *The start-up check*).
3. **Do not component-scan `eu.osmosis.auth.core`.** The auto-configuration sets it up; scanning it
   too registers its beans a second time, ahead of Spring Boot's own, and hides ordering bugs.
4. **Check privileges, never "signed in".** A guest is now a signed-in user, so
   `isAuthenticated()`, `getUserPrincipal() != null` or "not `anonymousUser`" no longer mean "the
   owner". Use `Privileges.has("notes:edit")` (or `hasRole("ADMIN")`, which only the owner has).

```java
@RestController
@RequiresPrivilege("notes:view")                 // the default for every method below
class NotesController {
    @GetMapping("/api/notes") List<Note> list() { … }                     // notes:view
    @RequiresPrivilege({"notes:edit", "notes:admin"})
    @PostMapping("/api/notes/{id}") void save(…) { … }                     // either one
    @PublicEndpoint
    @GetMapping("/api/status") Status status() { … }                       // anyone
}
```

### Who holds what

* **Every cookie is checked by osmosis-auth** (`GET /api/me` on its loopback door): the service holds
  no signing key, so changing the key restarts osmosis-auth alone. Answers are cached for 15 seconds per
  cookie; while osmosis-auth is away, the owner's last yes counts until the cookie runs out and a guest's
  for 5 minutes, so a restart of osmosis-auth never locks the owner out of a page already open.
* **The owner** (osmosis-auth answers `"owner": true`) holds every privilege (`*`) and is the only one
  with `ROLE_ADMIN`.
* **Anyone else** with a cookie osmosis-auth accepts holds what it says. A guest never holds `*`, a wildcard or `ROLE_ADMIN`, whatever the answer says.
* Matching: `*` holds everything; a required `x:*` is met by any held `x:…`; anything else must match exactly.

`Privileges.current()` gives the current user's privileges, `Privileges.has(p)` checks one.
`GET /osmosis/me` answers `{"user","owner","privileges"}` with only this service's privileges (or `["*"]`
for the owner), never cached; it needs any privilege of this service, so a page can ask what to show.

### What "public" means

* For a **controller method**, its annotation decides, and nothing else. `osmosis.auth.public-paths`
  never opens a method that asks for a privilege — even `public-paths: /**` leaves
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

### The lookup

Every cookie, the owner's included, is checked with `GET http://127.0.0.1:8209/api/me`
(`osmosis.auth.lookup-url`), the loopback listener of osmosis-auth, with only the `osmosis_sso` cookie forwarded.

* Gives up after 0.5 s to connect and 1.5 s in all.
* An answer, a refusal (401) included, is reused for **15 seconds**. A revoked guest loses access
  within that time.
* If osmosis-auth fails or is slow, the last good answer is used: the owner's until the cookie runs out,
  a guest's if it is at most **5 minutes** old. With nothing to fall back on, the person is treated as
  not signed in.
* At most 1000 cookies are remembered, keyed by a hash of the cookie, and none past its expiry.
  The cookie itself is never logged.
* A cookie osmosis-auth refuses (401: signed out, expired, or the account removed) counts as not signed
  in, so a browser goes to the login. A guest who is still signed in but holds nothing here sees the
  "no access" page instead.

### Long streams

The wall checks a stream once, when it opens. A server-sent-events stream or anything else that stays
open must ask again every so often and close itself when the answer is no:

```java
if (!accessRecheck.stillHas(auth, "notes:view")) emitter.complete();
```

`AccessRecheck.stillHas(auth, privilege)` is false once the cookie has expired, and it asks the lookup
again for everyone, the owner included (so a revocation or a sign-out shows within 15 s; while the
sign-in service is unreachable the lookup's last yes is reused, as for requests). Keep the `Authentication` from the request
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
| `osmosis.auth.service` | *(required)* | This service's privilege prefix, e.g. `notes`. |
| `osmosis.auth.public-paths` | *(empty)* | Comma-separated Ant patterns left **outside** the wall, for anything that is not a controller method (static files, mostly). Never opens a `@RequiresPrivilege` method. |
| `osmosis.auth.lookup-url` | `http://127.0.0.1:8209/api/me` | Where every cookie is checked: who it belongs to, whether that is the owner, and what a guest holds. |
| `osmosis.auth.app-name` | the service name in words | The name on the "no access" page. |
| `osmosis.auth.csrf-ignore-patterns` | *(empty)* | Patterns exempt from CSRF (machine endpoints). |
| `osmosis.auth.domain` | *(required)* | The domain every service lives under; also read from `BASE_DOMAIN`, so every service can share one setting. The login cookie is shared by every host under it, and the login is expected at `https://auth.<domain>/`. `localhost` or an IP address gets a cookie for that one host instead (browsers refuse anything else there), which every port on it still receives. |
| `osmosis.auth.url` | `https://auth.<domain>/` | Where the central login lives, when it is not at the address above — e.g. `http://localhost:8210/` for a local setup. |

Every property can also be set as an environment variable: upper-case it and turn dots and dashes
into underscores (`OSMOSIS_AUTH_DOMAIN`, `OSMOSIS_AUTH_URL`). Running a service takes only
`BASE_DOMAIN`: no signing key, no owner name and no password hash (only osmosis-auth holds those). A
service missing the domain refuses to start and says so.

Always public for anything that is not a controller method: `/error`, `/actuator/**`, `/app.css`,
`/app.js`, `/version`, the favicons and `/brand.css` (the app's colour). `/actuator/**` must stay open — it is bound to a separate 127.0.0.1-only port, and a
deployer can poll `/actuator/health` to decide whether to roll a release back.

### A trap worth knowing

`osmosis.auth.url` is the login **page**, served at the root of the auth host. `GET /login` is not
mapped there — it only accepts the form POST — so pointing this at `…/login` yields a 405 error page
instead of a login form. That is a bug a service actually shipped. The value is
normalised to end in `/`, and `SsoRedirectSchemeTest` pins the shape of the URL the wall builds.

## Licence

Apache License 2.0, see LICENSE.

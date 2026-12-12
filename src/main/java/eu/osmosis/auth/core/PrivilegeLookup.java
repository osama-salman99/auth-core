package eu.osmosis.auth.core;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Asks osmosis-auth who a login cookie belongs to ({@code GET /api/me} on the loopback-only listener,
 * with only the {@code osmosis_sso} cookie forwarded): whether it is real, the user's name, whether that
 * is the owner, and what a guest holds. The service itself holds no signing key, so this is the only
 * way it knows anyone.
 *
 * <p>Answers are cached per cookie (keyed by its SHA-256, never the cookie itself): a 200 or a 401 is
 * reused for 15 seconds. When osmosis-auth cannot be reached, answers 5xx or is too slow, the last 200
 * answer is reused: the owner's until the cookie runs out (so a restart of osmosis-auth never locks the
 * owner out of a page already open), a guest's for up to 5 minutes. With nothing to reuse nobody is
 * signed in. Nothing is kept past the cookie's own expiry, and the cache holds at most
 * {@value #MAX_ENTRIES} cookies.
 */
public final class PrivilegeLookup {

    public static final String DEFAULT_URL = "http://127.0.0.1:8209/api/me";
    static final long FRESH_MILLIS = 15_000;
    static final long STALE_LIMIT_MILLIS = 5 * 60_000;
    static final int MAX_ENTRIES = 1000;
    static final Duration CONNECT_TIMEOUT = Duration.ofMillis(500);
    static final Duration TOTAL_TIMEOUT = Duration.ofMillis(1500);

    /** The only shape a guest's privilege may have; {@code *} and anything odd is dropped. */
    private static final Pattern HELD = Pattern.compile("[a-z0-9-]+:[a-z0-9-]+");

    private static final Logger log = LoggerFactory.getLogger(PrivilegeLookup.class);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final URI url;
    private final LongSupplier clock;
    private final Duration totalTimeout;
    private final HttpClient client;
    private final Map<String, Entry> cache = new LinkedHashMap<>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Entry> eldest) {
            return size() > MAX_ENTRIES;
        }
    };
    private final Map<String, CompletableFuture<Answer>> inFlight = new ConcurrentHashMap<>();

    public PrivilegeLookup(String url) {
        this(url, TOTAL_TIMEOUT);
    }

    /**
     * {@code timeout} is how long one call to osmosis-auth may take (1.5 s in production). Tests on a busy
     * build server give it longer: a lookup that runs out of time means no privileges, and a slow JVM once
     * failed a test that way.
     */
    public PrivilegeLookup(String url, Duration timeout) {
        this(URI.create(url == null || url.isBlank() ? DEFAULT_URL : url.trim()), System::currentTimeMillis, timeout);
    }

    PrivilegeLookup(URI url, LongSupplier clock) {
        this(url, clock, TOTAL_TIMEOUT);
    }

    PrivilegeLookup(URI url, LongSupplier clock, Duration timeout) {
        this.url = url;
        this.clock = clock;
        this.totalTimeout = timeout == null || timeout.isNegative() || timeout.isZero() ? TOTAL_TIMEOUT : timeout;
        // Connecting gets a third of the time, and never less than half a second.
        Duration connect = this.totalTimeout.dividedBy(3);
        this.client = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(connect.compareTo(CONNECT_TIMEOUT) < 0 ? CONNECT_TIMEOUT : connect)
                .followRedirects(HttpClient.Redirect.NEVER)
                .proxy(HttpClient.Builder.NO_PROXY)
                .build();
    }

    /** One answer from osmosis-auth: a 200 (who, and privileges as given) or a 401 (nobody). */
    private record Answer(boolean ok200, boolean owner, Set<String> privileges) {}

    /** Who a cookie belongs to, as osmosis-auth said: the name, whether that is the owner, and when it runs out. */
    public record Check(String user, boolean owner, long exp) {}

    /**
     * Who {@code cookie} belongs to, or empty when nobody is signed in by it (it does not parse, has run out,
     * osmosis-auth refuses it, or osmosis-auth is away with no earlier answer to reuse). Never throws.
     */
    public Optional<Check> check(String cookie, long nowEpochSeconds) {
        SsoCookie.Claim claim = SsoCookie.claim(cookie, nowEpochSeconds);
        if (claim == null) return Optional.empty();
        Answer a = answer(cookie, claim.user(), claim.exp());
        if (a == null || !a.ok200) return Optional.empty();
        return Optional.of(new Check(claim.user(), a.owner, claim.exp()));
    }

    private record Entry(Answer answer, long fetchedAt, long expiresAtMillis) {}

    /**
     * The privileges of the guest whose verified cookie this is. {@code user} is the name in the cookie;
     * an answer about anyone else counts as no privileges. Never throws, never returns {@code *}.
     */
    public Set<String> privileges(String cookie, String user, long cookieExpEpochSeconds) {
        Answer a = answer(cookie, user, cookieExpEpochSeconds);
        return a == null ? Set.of() : a.privileges;
    }

    /** The answer to use for this cookie right now (fresh, cached or reused while osmosis-auth is away), or null. */
    private Answer answer(String cookie, String user, long cookieExpEpochSeconds) {
        long now = clock.getAsLong();
        long expiresAt = cookieExpEpochSeconds * 1000;
        if (cookie == null) return null;
        String key = sha256(cookie);
        if (now >= expiresAt) {
            synchronized (cache) {
                cache.remove(key);
            }
            return null;
        }
        Entry last;
        synchronized (cache) {
            last = cache.get(key);
            if (last != null && now >= last.expiresAtMillis) {
                cache.remove(key);
                last = null;
            }
        }
        if (last != null && now - last.fetchedAt < FRESH_MILLIS) return last.answer;

        Answer fresh = fetchShared(key, cookie, user);
        if (fresh != null) {
            synchronized (cache) {
                cache.values().removeIf(e -> now >= e.expiresAtMillis); // nothing outlives its cookie
                cache.put(key, new Entry(fresh, now, expiresAt));
            }
            return fresh;
        }
        // osmosis-auth is away: the owner's last yes holds until the cookie runs out (the entry never outlives
        // it), a guest's for STALE_LIMIT_MILLIS.
        if (last != null && last.answer.ok200 && (last.answer.owner || now - last.fetchedAt <= STALE_LIMIT_MILLIS)) {
            return last.answer;
        }
        return null;
    }

    int cachedEntries() {
        synchronized (cache) {
            return cache.size();
        }
    }

    // Requests for the same cookie that arrive together share one call (a page opening several streams).
    private Answer fetchShared(String key, String cookie, String user) {
        CompletableFuture<Answer> mine = new CompletableFuture<>();
        CompletableFuture<Answer> running = inFlight.putIfAbsent(key, mine);
        if (running != null) {
            try {
                return running.get(totalTimeout.toMillis() + 100, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            } catch (Exception e) {
                return null;
            }
        }
        Answer answer = null;
        try {
            answer = fetch(cookie, user);
        } finally {
            inFlight.remove(key, mine);
            mine.complete(answer);
        }
        return answer;
    }

    /** The answer, or {@code null} for anything that is not a usable 200 or 401 (the error case). */
    private Answer fetch(String cookie, String user) {
        HttpRequest request = HttpRequest.newBuilder(url)
                .timeout(totalTimeout)
                .header("Cookie", SsoCookie.NAME + "=" + cookie)
                .header("Accept", "application/json")
                .GET()
                .build();
        CompletableFuture<HttpResponse<String>> call =
                client.sendAsync(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        HttpResponse<String> response;
        try {
            response = call.get(totalTimeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            call.cancel(true);
            Thread.currentThread().interrupt();
            return null;
        } catch (Exception e) {
            call.cancel(true);
            // The exception names the URL at most; the cookie travels in a header and is never in it.
            log.warn("Privilege lookup at {} failed ({}); falling back to the last answer if there is one",
                    url, e.getClass().getSimpleName());
            return null;
        }
        int status = response.statusCode();
        if (status == 401) return new Answer(false, false, Set.of());
        if (status != 200) {
            log.warn("Privilege lookup at {} answered {}; falling back to the last answer if there is one",
                    url, status);
            return null;
        }
        try {
            JsonNode body = JSON.readTree(response.body());
            JsonNode named = body.path("user");
            if (!named.isString() || !named.stringValue().equals(user)) {
                log.warn("Privilege lookup answered for a different user than the cookie names; not signed in");
                return new Answer(false, false, Set.of());
            }
            Set<String> held = new LinkedHashSet<>();
            JsonNode list = body.path("privileges");
            if (list.isArray()) {
                for (int i = 0; i < list.size(); i++) {
                    JsonNode p = list.get(i);
                    if (p.isString() && HELD.matcher(p.stringValue()).matches()) held.add(p.stringValue());
                }
            }
            boolean owner = body.path("owner").isBoolean() && body.path("owner").booleanValue();
            return new Answer(true, owner, Collections.unmodifiableSet(held));
        } catch (RuntimeException e) {
            log.warn("Privilege lookup at {} sent an answer that is not the expected JSON", url);
            return null;
        }
    }

    static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}

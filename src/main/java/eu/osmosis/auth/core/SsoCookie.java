package eu.osmosis.auth.core;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Optional;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The shared single-sign-on cookie for every admin surface under one domain ({@code *.example.test}
 * for this fleet, {@code osmosis.auth.domain} anywhere else). The wire
 * format is mirrored, byte for byte, in osmosis-auth (which mints it), session-controller's
 * {@code server.py} (Python) and vps-health's {@code sso.go} (Go), so a cookie minted by any of
 * them validates in all of them:
 *
 * <pre>
 *   value = base64url( "&lt;user&gt;:&lt;exp&gt;:&lt;sig&gt;" )
 *   v1 (the owner only)   sig = lowercase-hex HMAC-SHA256( key = SSO_SIGNING_KEY, msg = "&lt;user&gt;:&lt;exp&gt;" )
 *   v2 (everyone else)    k2  = HMAC-SHA256( key = SSO_SIGNING_KEY, msg = "osmosis-sso-users-v2" )   (32 raw bytes)
 *                         sig = lowercase-hex HMAC-SHA256( key = k2, msg = "&lt;user&gt;:&lt;exp&gt;" )
 * </pre>
 *
 * A v1 signature counts only on the owner's name and a v2 signature only on any other name, so a
 * service that has not been upgraded (it computes v1 only) stays owner-only by itself: it rejects every
 * v2 cookie. {@link #verify} is the check that knows both; {@link #valid} is the old v1-only check.
 *
 * The key is {@code SSO_SIGNING_KEY} — a dedicated random secret from the shared secrets file
 * (see {@link SsoSecurityConfig}), NOT the admin password hash. It is deliberately separate
 * so the crackable bcrypt hash never signs a bearer token; rotating {@code SSO_SIGNING_KEY}
 * (not changing the password) is what invalidates every outstanding cookie (a global logout).
 *
 * <p>{@code SsoCookieTest} pins a cross-language interop vector. If that test breaks, single
 * sign-on across the fleet breaks — do not "fix" it by updating the expected string.
 */
public final class SsoCookie {

    public static final String NAME = "osmosis_sso";
    /** The domain the services live under when {@code osmosis.auth.domain} is not set. */
    public static final String DEFAULT_DOMAIN = "example.test";
    public static final int MAX_AGE_SECONDS = 90 * 24 * 60 * 60;

    private SsoCookie() {}

    /**
     * The configured site domain, tidied: trimmed, lower-cased, without a leading dot, and
     * {@link #DEFAULT_DOMAIN} when blank (an empty {@code OSMOSIS_AUTH_DOMAIN=} line is a typo, not a
     * request for no domain at all).
     */
    public static String siteDomain(String configured) {
        String d = configured == null ? "" : configured.trim().toLowerCase(Locale.ROOT);
        while (d.startsWith(".")) d = d.substring(1);
        return d.isEmpty() ? DEFAULT_DOMAIN : d;
    }

    /**
     * The {@code Domain} attribute that shares the cookie with every host under {@code domain},
     * written as {@code "; Domain=.<domain>"} so it drops straight into a Set-Cookie header. Empty for
     * {@code localhost}, an IP address or any other name without a dot: browsers refuse a Domain like
     * that, and a cookie without one is already sent to every port on the same host, which is all a
     * local setup needs.
     */
    public static String domainAttribute(String domain) {
        String d = siteDomain(domain);
        return isHostOnly(d) ? "" : "; Domain=." + d;
    }

    /** True for a name a cookie cannot be shared across: localhost, an IP address, a single label. */
    public static boolean isHostOnly(String domain) {
        String d = siteDomain(domain);
        return !d.contains(".") || d.contains(":") || d.matches("[0-9.]+");
    }

    /** Who a valid cookie belongs to, whether that is the owner, and when it runs out (epoch seconds). */
    public record Identity(String user, boolean owner, long exp) {
        /** When the cookie was issued: cookies always live {@link #MAX_AGE_SECONDS}, so it is derived. */
        public long issuedAt() {
            return exp - MAX_AGE_SECONDS;
        }
    }

    private static final String V2_LABEL = "osmosis-sso-users-v2";

    private static byte[] hmac(byte[] key, String message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }

    private static String sign(String key, String payload) {
        return HexFormat.of().formatHex(hmac(key.getBytes(StandardCharsets.UTF_8), payload));
    }

    /** The v2 signing key, derived from the shared key so no second secret has to be handed out. */
    static byte[] v2Key(String key) {
        return hmac(key.getBytes(StandardCharsets.UTF_8), V2_LABEL);
    }

    private static String signV2(String key, String payload) {
        return HexFormat.of().formatHex(hmac(v2Key(key), payload));
    }

    /**
     * A v1 cookie, the only kind the owner is given (so old and decommissioned services keep letting the
     * owner in). Minting one for anyone else produces a cookie {@link #verify} refuses.
     */
    public static String mint(String key, String user, long exp) {
        return encode(user + ":" + exp, sign(key, user + ":" + exp));
    }

    /** A v2 cookie, the kind osmosis-auth gives every user who is not the owner. */
    public static String mintV2(String key, String user, long exp) {
        return encode(user + ":" + exp, signV2(key, user + ":" + exp));
    }

    private static String encode(String payload, String sig) {
        String raw = payload + ":" + sig;
        return Base64.getUrlEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Checks a cookie against both formats: a v1 signature is accepted only on {@code ownerUsername}, a
     * v2 signature only on any other name, and either only while {@code exp > now}. Anything else —
     * a v1 cookie on a guest's name, a v2 cookie on the owner's — is empty, exactly like a forged one.
     */
    public static Optional<Identity> verify(String key, String ownerUsername, String cookie, long now) {
        if (key == null || key.isEmpty() || ownerUsername == null || ownerUsername.isEmpty()) {
            return Optional.empty();
        }
        Parts p = parse(cookie);
        if (p == null || p.exp <= now || p.user.isEmpty()) return Optional.empty();
        boolean owner = p.user.equals(ownerUsername);
        String expected = owner ? sign(key, p.payload) : signV2(key, p.payload);
        if (!constantTimeEquals(p.sig, expected)) return Optional.empty();
        return Optional.of(new Identity(p.user, owner, p.exp));
    }

    /**
     * The old check: a v1 signature on any name. It cannot tell the owner from anyone else, so it is
     * kept only for callers that have not moved to {@link #verify}.
     *
     * @deprecated says nothing about whose cookie it is; use {@link #verify}, which also knows v2 cookies.
     */
    @Deprecated(since = "authz")
    public static boolean valid(String key, String cookie, long now) {
        if (key == null || key.isEmpty()) return false;
        Parts p = parse(cookie);
        return p != null && constantTimeEquals(p.sig, sign(key, p.payload)) && p.exp > now;
    }

    private record Parts(String user, long exp, String payload, String sig) {}

    // "<user>:<exp>:<sig>", split on the last two colons (a user name could hold a colon; exp and sig cannot).
    private static Parts parse(String cookie) {
        if (cookie == null || cookie.isEmpty()) return null;
        String raw;
        try {
            raw = new String(Base64.getUrlDecoder().decode(cookie), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
        int i2 = raw.lastIndexOf(':');
        if (i2 < 0) return null;
        int i1 = raw.lastIndexOf(':', i2 - 1);
        if (i1 < 0) return null;
        try {
            return new Parts(raw.substring(0, i1), Long.parseLong(raw.substring(i1 + 1, i2)),
                    raw.substring(0, i2), raw.substring(i2 + 1));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        byte[] x = a.getBytes(StandardCharsets.UTF_8);
        byte[] y = b.getBytes(StandardCharsets.UTF_8);
        if (x.length != y.length) return false;
        int r = 0;
        for (int i = 0; i < x.length; i++) r |= x[i] ^ y[i];
        return r == 0;
    }
}

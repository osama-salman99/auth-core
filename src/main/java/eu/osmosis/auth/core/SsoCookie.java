package eu.osmosis.auth.core;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The shared single-sign-on cookie for every service under one domain ({@code osmosis.auth.domain}).
 * Only osmosis-auth (the login service) holds the key, mints the cookie and checks its signature; every
 * other service asks osmosis-auth through {@link PrivilegeLookup} and reads nothing here but the name and
 * expiry ({@link #claim}). The format, kept here for tests and as the record of what osmosis-auth does:
 *
 * <pre>
 *   value = base64url( "&lt;user&gt;:&lt;exp&gt;:&lt;sig&gt;" )
 *   v1 (the owner only)   sig = lowercase-hex HMAC-SHA256( key = SSO_SIGNING_KEY, msg = "&lt;user&gt;:&lt;exp&gt;" )
 *   v2 (everyone else)    k2  = HMAC-SHA256( key = SSO_SIGNING_KEY, msg = "osmosis-sso-users-v2" )   (32 raw bytes)
 *                         sig = lowercase-hex HMAC-SHA256( key = k2, msg = "&lt;user&gt;:&lt;exp&gt;" )
 * </pre>
 *
 * A v1 signature counts only on the owner's name and a v2 signature only on any other name.
 *
 * The key is {@code SSO_SIGNING_KEY}, a dedicated random secret that only osmosis-auth holds, NOT the
 * admin password hash. Rotating it (a restart of osmosis-auth alone) invalidates every outstanding cookie.
 *
 * <p>{@code SsoCookieTest} pins osmosis-auth's interop vector, so a test that mints cookies here makes the
 * same ones osmosis-auth does.
 */
public final class SsoCookie {

    public static final String NAME = "osmosis_sso";
    public static final int MAX_AGE_SECONDS = 90 * 24 * 60 * 60;

    private SsoCookie() {}

    /**
     * The configured site domain, tidied: trimmed, lower-cased, without a leading dot. Empty when
     * blank: there is no default, and {@link SsoSecurityConfig} refuses to start without one.
     */
    public static String siteDomain(String configured) {
        String d = configured == null ? "" : configured.trim().toLowerCase(Locale.ROOT);
        while (d.startsWith(".")) d = d.substring(1);
        return d;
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

    /** The name and expiry a cookie claims, read without checking its signature (osmosis-auth does that). */
    public record Claim(String user, long exp) {}

    /**
     * What {@code cookie} claims, or null when it does not parse, names nobody or has run out at {@code now}.
     * Says nothing about whether the cookie is real: only {@link PrivilegeLookup} (osmosis-auth) can.
     */
    public static Claim claim(String cookie, long now) {
        Parts p = parse(cookie);
        if (p == null || p.exp <= now || p.user.isEmpty()) return null;
        return new Claim(p.user, p.exp);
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
}

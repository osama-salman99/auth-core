package eu.osmosis.auth.core;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * The current request's privileges, and the one matching rule every check uses: holding {@code *} gives
 * everything; a required {@code x:*} is met by any held privilege starting with {@code x:}; anything
 * else needs the exact name.
 */
public final class Privileges {

    /** The owner's privilege: every privilege there is, including ones added later. */
    public static final String ALL = "*";

    private static final Pattern NAME = Pattern.compile("[a-z0-9-]+:([a-z0-9-]+|\\*)");

    private Privileges() {}

    /** The current request's privileges ({@code {"*"}} for the owner); empty when nobody is signed in. */
    public static Set<String> current() {
        return of(SecurityContextHolder.getContext().getAuthentication());
    }

    /** True when the current request holds {@code required}. */
    public static boolean has(String required) {
        return has(SecurityContextHolder.getContext().getAuthentication(), required);
    }

    /** True when {@code auth} holds {@code required}. Nobody signed in holds nothing. */
    public static boolean has(Authentication auth, String required) {
        return matches(of(auth), required);
    }

    /** The matching rule on its own: does a holder of {@code held} have {@code required}? */
    public static boolean matches(Collection<String> held, String required) {
        if (held == null || required == null || required.isEmpty()) return false;
        if (held.contains(ALL)) return true;
        if (required.endsWith(":*")) {
            String prefix = required.substring(0, required.length() - 1); // keeps the colon
            if (prefix.length() < 2) return false;
            for (String h : held) {
                if (h.startsWith(prefix) && h.length() > prefix.length()) return true;
            }
            return false;
        }
        return held.contains(required);
    }

    static Set<String> of(Authentication auth) {
        if (auth == null || !auth.isAuthenticated() || auth instanceof AnonymousAuthenticationToken) {
            return Set.of();
        }
        if (auth instanceof OsmosisAuthentication o) return o.privileges();
        Set<String> out = new LinkedHashSet<>();
        for (GrantedAuthority a : auth.getAuthorities()) {
            String name = a.getAuthority();
            if (name != null && (ALL.equals(name) || NAME.matcher(name).matches())) out.add(name);
        }
        return Set.copyOf(out);
    }
}

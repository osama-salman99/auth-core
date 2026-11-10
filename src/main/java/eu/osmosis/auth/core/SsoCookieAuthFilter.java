package eu.osmosis.auth.core;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Instant;
import java.util.Optional;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates a request that carries a valid shared {@link SsoCookie}. This is what makes a login
 * on any other {@code *.example.test} surface count here too, and what lets a login survive an
 * app restart (the self-signed cookie is re-validated with no server-side state).
 *
 * <p>The owner's cookie (v1) signs the owner in with every privilege, decided here and now with no
 * network call. Anyone else's (v2) signs them in under their own name; their privileges are asked of
 * osmosis-auth through {@link PrivilegeLookup} when first needed. Without a lookup (the old
 * two-argument constructor) only the owner is let in.
 */
public class SsoCookieAuthFilter extends OncePerRequestFilter {

    private final String key;
    private final String ownerUsername;
    private final PrivilegeLookup lookup;

    /**
     * Signs in the owner only; every other cookie is ignored.
     *
     * @deprecated use {@link #SsoCookieAuthFilter(String, String, PrivilegeLookup)} so guests are known too.
     */
    @Deprecated(since = "authz")
    public SsoCookieAuthFilter(String key, String username) {
        this(key, username, null);
    }

    /** {@code lookup} may be {@code null}, which lets only the owner in. */
    public SsoCookieAuthFilter(String key, String ownerUsername, PrivilegeLookup lookup) {
        this.key = key;
        this.ownerUsername = ownerUsername;
        this.lookup = lookup;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        SecurityContextHolderStrategy contexts = SecurityContextHolder.getContextHolderStrategy();
        Authentication existing = contexts.getContext().getAuthentication();
        if (existing == null || existing instanceof AnonymousAuthenticationToken) {
            Authentication auth = authenticate(req);
            if (auth != null) {
                SecurityContext context = contexts.createEmptyContext();
                context.setAuthentication(auth);
                contexts.setContext(context);
            }
        }
        chain.doFilter(req, res);
    }

    private Authentication authenticate(HttpServletRequest req) {
        if (req.getCookies() == null) return null;
        long now = Instant.now().getEpochSecond();
        for (Cookie c : req.getCookies()) {
            if (!SsoCookie.NAME.equals(c.getName())) continue;
            Optional<SsoCookie.Identity> id = SsoCookie.verify(key, ownerUsername, c.getValue(), now);
            if (id.isEmpty()) continue;
            if (id.get().owner()) return OsmosisAuthentication.owner(id.get().user(), id.get().exp());
            if (lookup != null) {
                return OsmosisAuthentication.guest(id.get().user(), id.get().exp(), c.getValue(), lookup);
            }
        }
        return null;
    }

    /**
     * A live stream or a delayed answer is finished on a second pass (the async dispatch), and the wall checks that
     * pass too. Nothing carries the login over to it, so the cookie must be read again there; skipped, the pass looks
     * signed out, a delayed answer goes to the login and every stream that ends logs an Access Denied.
     */
    @Override
    protected boolean shouldNotFilterAsyncDispatch() {
        return false;
    }
}

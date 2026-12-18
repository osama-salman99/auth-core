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
 * Authenticates a request that carries the shared {@link SsoCookie}. This is what makes a login on any
 * other service under the same domain count here too, and what lets a login survive an app restart.
 *
 * <p>The service holds no signing key: whether the cookie is real, whose it is and whether that is the
 * owner are all asked of osmosis-auth through {@link PrivilegeLookup} (cached, and an answer already had
 * keeps counting while osmosis-auth restarts). So changing the key only ever restarts osmosis-auth.
 */
public class SsoCookieAuthFilter extends OncePerRequestFilter {

    private final PrivilegeLookup lookup;

    public SsoCookieAuthFilter(PrivilegeLookup lookup) {
        if (lookup == null) throw new IllegalArgumentException("a PrivilegeLookup is required");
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
            Optional<PrivilegeLookup.Check> who = lookup.check(c.getValue(), now);
            if (who.isEmpty()) continue;
            if (who.get().owner()) {
                return OsmosisAuthentication.owner(who.get().user(), who.get().exp(), c.getValue(), lookup);
            }
            return OsmosisAuthentication.guest(who.get().user(), who.get().exp(), c.getValue(), lookup);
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

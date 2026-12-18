package eu.osmosis.auth.core;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * A request signed in with the shared cookie. The principal is the real user name; the authorities are
 * that user's privileges. The owner holds {@code *} and is the only one ever given {@code ROLE_ADMIN}.
 *
 * <p>A guest's privileges are fetched from osmosis-auth the first time something asks for them, so a
 * public endpoint never causes a lookup. The cookie is kept (privately, never printed) only so that
 * {@link AccessRecheck} can ask again for a long-lived stream.
 */
public final class OsmosisAuthentication implements Authentication {

    private static final long serialVersionUID = 1L;
    static final String ADMIN_ROLE = "ROLE_ADMIN";
    private static final Set<String> OWNER_PRIVILEGES = Set.of(Privileges.ALL);

    private final String user;
    private final boolean owner;
    private final long exp;
    private final transient String cookie;
    private final transient PrivilegeLookup lookup;
    private transient volatile Set<String> privileges;
    private volatile boolean authenticated = true;
    private Object details;

    private OsmosisAuthentication(String user, boolean owner, long exp, String cookie, PrivilegeLookup lookup) {
        this.user = user;
        this.owner = owner;
        this.exp = exp;
        this.cookie = cookie;
        this.lookup = lookup;
    }

    /** An owner with no cookie kept: every privilege on this request, but {@link AccessRecheck} cannot ask again. */
    static OsmosisAuthentication owner(String user, long exp) {
        return new OsmosisAuthentication(user, true, exp, null, null);
    }

    static OsmosisAuthentication owner(String user, long exp, String cookie, PrivilegeLookup lookup) {
        return new OsmosisAuthentication(user, true, exp, cookie, lookup);
    }

    static OsmosisAuthentication guest(String user, long exp, String cookie, PrivilegeLookup lookup) {
        return new OsmosisAuthentication(user, false, exp, cookie, lookup);
    }

    /** True only for the owner's own cookie. */
    public boolean isOwner() {
        return owner;
    }

    /** When the cookie runs out, in epoch seconds. */
    public long expiresAt() {
        return exp;
    }

    /** The privileges held: {@code {"*"}} for the owner, otherwise what osmosis-auth answered. */
    public Set<String> privileges() {
        if (owner) return OWNER_PRIVILEGES;
        Set<String> p = privileges;
        if (p == null) {
            synchronized (this) {
                p = privileges;
                if (p == null) {
                    p = lookup == null ? Set.of() : lookup.privileges(cookie, user, exp);
                    privileges = p;
                }
            }
        }
        return p;
    }

    String cookie() {
        return cookie;
    }

    PrivilegeLookup lookup() {
        return lookup;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        List<GrantedAuthority> out = new ArrayList<>();
        for (String p : privileges()) out.add(new SimpleGrantedAuthority(p));
        if (owner) out.add(new SimpleGrantedAuthority(ADMIN_ROLE));
        return List.copyOf(out);
    }

    @Override
    public Object getCredentials() {
        return null;
    }

    @Override
    public Object getDetails() {
        return details;
    }

    public void setDetails(Object details) {
        this.details = details;
    }

    @Override
    public Object getPrincipal() {
        return user;
    }

    @Override
    public String getName() {
        return user;
    }

    @Override
    public boolean isAuthenticated() {
        return authenticated;
    }

    @Override
    public void setAuthenticated(boolean value) {
        if (value) throw new IllegalArgumentException("Only the cookie check can mark a request signed in");
        authenticated = false;
    }

    @Override
    public String toString() {
        return "OsmosisAuthentication[user=" + user + ", owner=" + owner + "]";
    }
}

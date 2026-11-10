package eu.osmosis.auth.core;

import java.time.Instant;
import org.springframework.security.core.Authentication;

/**
 * Asks again whether a signed-in user still holds a privilege — for a stream or any other answer that
 * stays open long after its request was checked. Call it every so often from the stream and end the
 * stream when it says no. It goes through the same 15-second lookup cache as requests do, and never
 * asks anyone about the owner.
 */
public class AccessRecheck {

    /** True while {@code auth}'s cookie is unexpired and its user still holds {@code privilege}. */
    public boolean stillHas(Authentication auth, String privilege) {
        if (auth instanceof OsmosisAuthentication o) {
            if (Instant.now().getEpochSecond() >= o.expiresAt() || !o.isAuthenticated()) return false;
            if (o.isOwner()) return Privileges.matches(o.privileges(), privilege);
            if (o.lookup() == null) return false;
            return Privileges.matches(o.lookup().privileges(o.cookie(), o.getName(), o.expiresAt()), privilege);
        }
        return Privileges.has(auth, privilege);
    }
}

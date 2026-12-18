package eu.osmosis.auth.core;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import org.springframework.security.core.Authentication;

/**
 * Asks again whether a signed-in user still holds a privilege — for a stream or any other answer that
 * stays open long after its request was checked. Call it every so often from the stream and end the
 * stream when it says no. It goes through the same 15-second lookup cache as requests do, for the owner
 * as for anyone else: a cookie the sign-in service no longer accepts (signed out, or cut off by "sign out
 * other devices") is told no. While the sign-in service cannot be reached the lookup reuses its last yes,
 * so a restart of it ends nobody's stream.
 */
public class AccessRecheck {

    /** True while {@code auth}'s cookie is unexpired and its user still holds {@code privilege}. */
    public boolean stillHas(Authentication auth, String privilege) {
        if (auth instanceof OsmosisAuthentication o) {
            if (Instant.now().getEpochSecond() >= o.expiresAt() || !o.isAuthenticated()) return false;
            if (o.lookup() == null) return false;
            Optional<PrivilegeLookup.Check> who = o.lookup().check(o.cookie(), Instant.now().getEpochSecond());
            if (who.isEmpty() || !who.get().user().equals(o.getName())) return false;
            if (who.get().owner()) return Privileges.matches(Set.of(Privileges.ALL), privilege);
            return Privileges.matches(o.lookup().privileges(o.cookie(), o.getName(), o.expiresAt()), privilege);
        }
        return Privileges.has(auth, privilege);
    }
}

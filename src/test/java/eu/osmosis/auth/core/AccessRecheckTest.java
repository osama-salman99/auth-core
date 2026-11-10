package eu.osmosis.auth.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;

/** A stream asks every so often whether its viewer may still watch; a revoked guest is told no. */
class AccessRecheckTest {

    private final FakeAuthServer auth = FakeAuthServer.start();
    private final AtomicLong clock = new AtomicLong(System.currentTimeMillis());
    private final PrivilegeLookup lookup = new PrivilegeLookup(URI.create(auth.url()), clock::get);
    private final AccessRecheck recheck = new AccessRecheck();

    @AfterEach
    void stop() {
        auth.close();
    }

    @Test
    void aRevokedGuestIsToldNoOnceTheRememberedAnswerRunsOut() {
        long exp = TestCookies.inAnHour();
        auth.grant("olga", "home-control:lights");
        var guest = OsmosisAuthentication.guest("olga", exp, TestCookies.v2("k", "olga", exp), lookup);
        assertThat(Privileges.has(guest, "home-control:lights")).isTrue();
        auth.grant("olga");
        assertThat(recheck.stillHas(guest, "home-control:lights")).as("within 15 s").isTrue();
        clock.addAndGet(15_000);
        assertThat(recheck.stillHas(guest, "home-control:lights")).isFalse();
        assertThat(recheck.stillHas(guest, "home-control:*")).isFalse();
    }

    @Test
    void anExpiredCookieIsToldNo() {
        long past = Instant.now().getEpochSecond() - 1;
        auth.grant("pia", "home-control:lights");
        var guest = OsmosisAuthentication.guest("pia", past, TestCookies.v2("k", "pia", past), lookup);
        assertThat(recheck.stillHas(guest, "home-control:lights")).isFalse();
        assertThat(recheck.stillHas(OsmosisAuthentication.owner("osmosis", past), "home-control:lights")).isFalse();
    }

    @Test
    void theOwnerIsNeverAskedAbout() {
        var owner = OsmosisAuthentication.owner("osmosis", TestCookies.inAnHour());
        assertThat(recheck.stillHas(owner, "home-control:lights")).isTrue();
        assertThat(auth.cookieHeaders).isEmpty();
    }

    @Test
    void nobodyHoldsAnything() {
        assertThat(recheck.stillHas(null, "home-control:lights")).isFalse();
        var anonymous = new AnonymousAuthenticationToken("k", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
        assertThat(recheck.stillHas(anonymous, "home-control:lights")).isFalse();
    }
}

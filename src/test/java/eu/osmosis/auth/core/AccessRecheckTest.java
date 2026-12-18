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
        auth.grant("olga", "notes:edit");
        var guest = OsmosisAuthentication.guest("olga", exp, TestCookies.v2("k", "olga", exp), lookup);
        assertThat(Privileges.has(guest, "notes:edit")).isTrue();
        auth.grant("olga");
        assertThat(recheck.stillHas(guest, "notes:edit")).as("within 15 s").isTrue();
        clock.addAndGet(15_000);
        assertThat(recheck.stillHas(guest, "notes:edit")).isFalse();
        assertThat(recheck.stillHas(guest, "notes:*")).isFalse();
    }

    @Test
    void anExpiredCookieIsToldNo() {
        long past = Instant.now().getEpochSecond() - 1;
        auth.grant("pia", "notes:edit");
        var guest = OsmosisAuthentication.guest("pia", past, TestCookies.v2("k", "pia", past), lookup);
        assertThat(recheck.stillHas(guest, "notes:edit")).isFalse();
        assertThat(recheck.stillHas(OsmosisAuthentication.owner("owner", past), "notes:edit")).isFalse();
    }

    @Test
    void anOwnerCookieTheSignInServiceRefusesIsToldNo() {
        long exp = TestCookies.inAnHour();
        String cookie = TestCookies.v1("k", "owner", exp);
        auth.owner("owner");
        var owner = OsmosisAuthentication.owner("owner", exp, cookie, lookup);
        assertThat(recheck.stillHas(owner, "notes:edit")).isTrue();
        auth.unauthorized("owner"); // signed out, or cut off by "sign out other devices"
        assertThat(recheck.stillHas(owner, "notes:edit")).as("within 15 s").isTrue();
        clock.addAndGet(15_000);
        assertThat(recheck.stillHas(owner, "notes:edit")).isFalse();
    }

    @Test
    void theOwnerKeepsTheStreamWhileTheSignInServiceIsAway() {
        long exp = TestCookies.inAnHour();
        auth.owner("owner");
        var owner = OsmosisAuthentication.owner("owner", exp, TestCookies.v1("k", "owner", exp), lookup);
        assertThat(recheck.stillHas(owner, "notes:edit")).isTrue();
        auth.fail("owner", 503);
        clock.addAndGet(20 * 60_000);
        assertThat(recheck.stillHas(owner, "notes:edit")).isTrue();
    }

    @Test
    void anOwnerMadeAGuestKeepsOnlyWhatTheGuestHolds() {
        long exp = TestCookies.inAnHour();
        auth.owner("owner");
        var owner = OsmosisAuthentication.owner("owner", exp, TestCookies.v1("k", "owner", exp), lookup);
        assertThat(recheck.stillHas(owner, "notes:edit")).isTrue();
        auth.grant("owner", "notes:view");
        clock.addAndGet(15_000);
        assertThat(recheck.stillHas(owner, "notes:edit")).isFalse();
        assertThat(recheck.stillHas(owner, "notes:view")).isTrue();
    }

    @Test
    void anOwnerWithNoCookieKeptCannotBeAskedAboutAndIsToldNo() {
        var owner = OsmosisAuthentication.owner("owner", TestCookies.inAnHour());
        assertThat(recheck.stillHas(owner, "notes:edit")).isFalse();
    }

    @Test
    void nobodyHoldsAnything() {
        assertThat(recheck.stillHas(null, "notes:edit")).isFalse();
        var anonymous = new AnonymousAuthenticationToken("k", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
        assertThat(recheck.stillHas(anonymous, "notes:edit")).isFalse();
    }
}

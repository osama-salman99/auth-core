package eu.osmosis.auth.core;

import static org.assertj.core.api.Assertions.assertThat;

import eu.osmosis.auth.testapp.TestApp;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * An app's tests can give the privilege lookup more time with {@code osmosis.auth.lookup-timeout}. On a busy
 * build server the 1.5 s a lookup gets in production once ran out, and the guest in the test got nothing
 * (home-app, 2026-11-14).
 */
@SpringBootTest(classes = TestApp.class,
        properties = {"SSO_SIGNING_KEY=" + LookupTimeoutSettingTest.KEY, "osmosis.auth.lookup-timeout=6s"})
class LookupTimeoutSettingTest {

    static final String KEY = "timeout-test-key";
    static final FakeAuthServer AUTH = FakeAuthServer.start();

    @DynamicPropertySource
    static void lookup(DynamicPropertyRegistry registry) {
        registry.add("osmosis.auth.lookup-url", AUTH::url);
    }

    @AfterAll
    static void stop() {
        AUTH.close();
    }

    @Autowired private PrivilegeLookup lookup;

    @Test
    void theSettingLetsALookupWaitLongerThanOneAndAHalfSeconds() {
        AUTH.slow("tess", 2_500, "test:view");
        long exp = TestCookies.inAnHour();
        assertThat(lookup.privileges(TestCookies.v2(KEY, "tess", exp), "tess", exp)).containsExactly("test:view");
    }
}

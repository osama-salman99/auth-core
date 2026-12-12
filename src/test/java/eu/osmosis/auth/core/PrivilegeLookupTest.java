package eu.osmosis.auth.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Future;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** The lookup against a fake osmosis-auth, with a hand-moved clock. */
class PrivilegeLookupTest {

    private static final String KEY = "lookup-test-key";

    private final FakeAuthServer auth = FakeAuthServer.start();
    private final AtomicLong clock = new AtomicLong(System.currentTimeMillis());
    private final PrivilegeLookup lookup = new PrivilegeLookup(URI.create(auth.url()), clock::get);
    private final long exp = clock.get() / 1000 + 3600;

    @AfterEach
    void stop() {
        auth.close();
    }

    private String cookie(String user) {
        return TestCookies.v2(KEY, user, exp);
    }

    private Set<String> ask(String user) {
        return lookup.privileges(cookie(user), user, exp);
    }

    @Test
    void anAnswerIsReusedFor15SecondsAndOnlyTheLoginCookieIsSent() {
        auth.grant("alice", "test:view", "notes:edit");
        assertThat(ask("alice")).containsExactlyInAnyOrder("test:view", "notes:edit");
        assertThat(auth.cookieHeaders).containsExactly(SsoCookie.NAME + "=" + cookie("alice"));
        clock.addAndGet(14_999);
        assertThat(ask("alice")).containsExactlyInAnyOrder("test:view", "notes:edit");
        assertThat(auth.hits("alice")).isEqualTo(1);
        clock.addAndGet(1);
        auth.grant("alice", "test:view");
        assertThat(ask("alice")).containsExactly("test:view");
        assertThat(auth.hits("alice")).isEqualTo(2);
    }

    private java.util.Optional<PrivilegeLookup.Check> check(String c) {
        return lookup.check(c, clock.get() / 1000);
    }

    @Test
    void osmosisAuthDecidesWhoTheOwnerIs() {
        auth.owner("olga");
        auth.grant("gus", "test:view");
        assertThat(check(cookie("olga"))).contains(new PrivilegeLookup.Check("olga", true, exp));
        assertThat(check(cookie("gus"))).contains(new PrivilegeLookup.Check("gus", false, exp));
        assertThat(check(cookie("nobody"))).as("401").isEmpty();
        assertThat(check("not-a-cookie")).isEmpty();
        assertThat(auth.hits("nobody")).isEqualTo(1);
    }

    @Test
    void whileOsmosisAuthIsAwayTheOwnersLastYesHoldsUntilTheCookieRunsOut() {
        auth.owner("olga");
        String c = cookie("olga");
        assertThat(check(c)).isPresent();
        auth.fail("olga", 503);
        clock.addAndGet(3_000_000);
        assertThat(check(c)).as("50 minutes later, auth still away").contains(new PrivilegeLookup.Check("olga", true, exp));
        clock.set(exp * 1000);
        assertThat(check(c)).as("the cookie has run out").isEmpty();
    }

    @Test
    void whileOsmosisAuthIsAwayAGuestsLastYesHoldsFiveMinutes() {
        auth.grant("gus", "test:view");
        String c = cookie("gus");
        assertThat(check(c)).isPresent();
        auth.fail("gus", 503);
        clock.addAndGet(300_000);
        assertThat(check(c)).isPresent();
        clock.addAndGet(1);
        assertThat(check(c)).isEmpty();
    }

    @Test
    void anOwnerAnswerAboutAnotherNameIsNobody() {
        auth.answerAs("gail", "owner", "*");
        assertThat(check(cookie("gail"))).isEmpty();
    }

    @Test
    void aRefusalIsRememberedToo() {
        auth.unauthorized("bob");
        assertThat(ask("bob")).isEmpty();
        assertThat(ask("bob")).isEmpty();
        assertThat(auth.hits("bob")).isEqualTo(1);
        clock.addAndGet(15_000);
        assertThat(ask("bob")).isEmpty();
        assertThat(auth.hits("bob")).isEqualTo(2);
    }

    @Test
    void whenOsmosisAuthFailsTheLastAnswerIsReusedForUpToFiveMinutes() {
        auth.grant("carol", "test:view");
        assertThat(ask("carol")).containsExactly("test:view");
        auth.fail("carol", 503);
        clock.addAndGet(16_000);
        assertThat(ask("carol")).containsExactly("test:view");
        auth.sendGarbage("carol");
        clock.addAndGet(300_000 - 16_000);
        assertThat(ask("carol")).as("exactly five minutes old").containsExactly("test:view");
        clock.addAndGet(1);
        assertThat(ask("carol")).as("older than five minutes").isEmpty();
        assertThat(auth.hits("carol")).isEqualTo(4);
    }

    @Test
    void aRememberedRefusalIsNotReusedAsAnAnswer() {
        auth.unauthorized("dora");
        assertThat(ask("dora")).isEmpty();
        auth.fail("dora", 500);
        clock.addAndGet(16_000);
        assertThat(ask("dora")).isEmpty();
    }

    @Test
    void withNothingRememberedAFailureMeansNoPrivileges() {
        PrivilegeLookup down = new PrivilegeLookup(URI.create("http://127.0.0.1:1/api/me"), clock::get);
        long started = System.nanoTime();
        assertThat(down.privileges(cookie("erin"), "erin", exp)).isEmpty();
        assertThat((System.nanoTime() - started) / 1_000_000).isLessThan(1_500);
        auth.fail("erin", 502);
        assertThat(ask("erin")).isEmpty();
    }

    @Test
    void aSlowAnswerIsGivenUpOnAfterOneAndAHalfSeconds() {
        auth.slow("finn", 4_000, "test:view");
        long started = System.nanoTime();
        assertThat(ask("finn")).isEmpty();
        long tookMillis = (System.nanoTime() - started) / 1_000_000;
        assertThat(tookMillis).isBetween(1_400L, 2_500L);
    }

    @Test
    void anAnswerAboutSomeoneElseGivesNothing() {
        auth.answerAs("gail", "owner", "test:view");
        assertThat(ask("gail")).isEmpty();
        auth.answerAs("hugo", "alice", "test:view");
        assertThat(ask("hugo")).isEmpty();
    }

    @Test
    void theStarAndOddNamesAreNeverTakenFromTheAnswer() {
        auth.grant("ivy", "*", "test:*", "Test:Edit", "test", "a:b:c", "ROLE_ADMIN", "test:view", " test:edit");
        assertThat(ask("ivy")).containsExactly("test:view");
    }

    @Test
    void nothingIsAskedOrKeptPastTheCookiesOwnExpiry() {
        long shortExp = clock.get() / 1000 + 10;
        String c = TestCookies.v2(KEY, "jack", shortExp);
        auth.grant("jack", "test:view");
        assertThat(lookup.privileges(c, "jack", shortExp)).containsExactly("test:view");
        assertThat(lookup.cachedEntries()).isEqualTo(1);
        clock.set(shortExp * 1000);
        assertThat(lookup.privileges(c, "jack", shortExp)).isEmpty();
        assertThat(auth.hits("jack")).isEqualTo(1);
        assertThat(lookup.cachedEntries()).isZero();
    }

    @Test
    void anExpiredEntryIsDroppedWhenAnythingNewIsRemembered() {
        long shortExp = clock.get() / 1000 + 10;
        auth.grant("kim", "test:view").grant("lea", "test:view");
        lookup.privileges(TestCookies.v2(KEY, "kim", shortExp), "kim", shortExp);
        clock.addAndGet(10_000);
        ask("lea");
        assertThat(lookup.cachedEntries()).isEqualTo(1);
    }

    @Test
    void theCacheHoldsAtMostAThousandCookies() {
        for (int i = 0; i <= PrivilegeLookup.MAX_ENTRIES; i++) ask("u" + i);
        assertThat(lookup.cachedEntries()).isEqualTo(PrivilegeLookup.MAX_ENTRIES);
    }

    @Test
    void requestsArrivingTogetherShareOneCall() throws Exception {
        auth.slow("max", 400, "test:view");
        CountDownLatch go = new CountDownLatch(1);
        List<Future<Set<String>>> answers = new ArrayList<>();
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            for (int i = 0; i < 8; i++) {
                answers.add(pool.submit(() -> {
                    go.await();
                    return ask("max");
                }));
            }
            go.countDown();
            for (Future<Set<String>> a : answers) assertThat(a.get()).containsExactly("test:view");
        }
        assertThat(auth.hits("max")).isEqualTo(1);
    }

    @Test
    void noCookieMeansNoCall() {
        assertThat(lookup.privileges(null, "nina", exp)).isEmpty();
        assertThat(auth.cookieHeaders).isEmpty();
    }
}

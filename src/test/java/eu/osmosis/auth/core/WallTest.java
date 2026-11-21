package eu.osmosis.auth.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import eu.osmosis.auth.testapp.TestApp;
import jakarta.servlet.http.Cookie;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.json.JsonCompareMode;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * The wall with guests: the owner's cookie opens everything, a guest's opens what osmosis-auth says
 * they hold, and nothing else counts. Each test uses its own guest name, because the wall remembers an
 * answer for 15 seconds and the tests share one running app.
 */
@SpringBootTest(classes = {TestApp.class, WallControllers.Things.class, WallControllers.Lobby.class},
        properties = "SSO_SIGNING_KEY=" + WallTest.KEY)
@AutoConfigureMockMvc
class WallTest {

    static final String KEY = "wall-test-key";
    static final FakeAuthServer AUTH = FakeAuthServer.start();

    @DynamicPropertySource
    static void lookup(DynamicPropertyRegistry registry) {
        registry.add("osmosis.auth.lookup-url", AUTH::url);
    }

    @AfterAll
    static void stop() {
        AUTH.close();
    }

    @Autowired private MockMvc mvc;

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping mappings;

    private static Cookie owner() {
        return new Cookie(SsoCookie.NAME, TestCookies.v1(KEY, "osmosis", TestCookies.inAnHour()));
    }

    private static Cookie guest(String user) {
        return new Cookie(SsoCookie.NAME, TestCookies.v2(KEY, user, TestCookies.inAnHour()));
    }

    private static MockHttpServletRequestBuilder page(String path, Cookie c) {
        return get(path).cookie(c).accept(MediaType.TEXT_HTML, MediaType.ALL);
    }

    private static MockHttpServletRequestBuilder api(String path, Cookie c) {
        return get(path).cookie(c).accept(MediaType.APPLICATION_JSON);
    }

    @Test
    void theOwnerGetsEverythingWithoutAskingOsmosisAuth() throws Exception {
        for (String path : new String[] {"/things", "/things/edit", "/things/either", "/things/any",
                "/things/open", "/lobby", "/lobby/back-room"}) {
            mvc.perform(api(path, owner())).andExpect(status().isOk());
        }
        mvc.perform(api("/things/42", owner())).andExpect(status().isOk()).andExpect(content().string("thing 42"));
        mvc.perform(api("/nothing-here", owner())).andExpect(status().isNotFound());
        mvc.perform(api("/osmosis/me", owner()))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(content().json("{\"user\":\"osmosis\",\"owner\":true,\"privileges\":[\"*\"]}", JsonCompareMode.STRICT));
        assertThat(AUTH.hits("osmosis")).isZero();
    }

    @Test
    void onlyTheOwnerIsAnAdmin() throws Exception {
        AUTH.grant("ana", "test:view");
        mvc.perform(api("/things/whoami", owner()))
                .andExpect(content().string(startsWith("osmosis ")))
                .andExpect(content().string(containsString("ROLE_ADMIN")));
        mvc.perform(api("/things/whoami", guest("ana")))
                .andExpect(status().isOk())
                .andExpect(content().string("ana [test:view]"));
    }

    @Test
    void aGuestGetsWhatTheyHoldAndNothingMore() throws Exception {
        AUTH.grant("alice", "test:view", "home-control:lights");
        mvc.perform(api("/things", guest("alice"))).andExpect(status().isOk()).andExpect(content().string("things"));
        mvc.perform(api("/things/any", guest("alice"))).andExpect(status().isOk());
        mvc.perform(api("/lobby", guest("alice"))).andExpect(status().isOk());
        mvc.perform(api("/nothing-here", guest("alice"))).andExpect(status().isNotFound());
        for (String path : new String[] {"/things/edit", "/things/either", "/lobby/back-room"}) {
            mvc.perform(api(path, guest("alice")))
                    .andExpect(status().isForbidden())
                    .andExpect(header().doesNotExist("Location"))
                    .andExpect(content().json("{\"error\":\"forbidden\"}", JsonCompareMode.STRICT));
        }
    }

    @Test
    void anyOneOfSeveralPrivilegesOpensAnEndpoint() throws Exception {
        AUTH.grant("amir", "test:admin");
        mvc.perform(api("/things/either", guest("amir"))).andExpect(status().isOk());
        mvc.perform(api("/things/any", guest("amir"))).andExpect(status().isOk());
        mvc.perform(api("/things", guest("amir"))).andExpect(status().isForbidden());
    }

    @Test
    void aGuestWithNothingHereSeesTheNoAccessPageNotTheLogin() throws Exception {
        AUTH.grant("bob", "home-control:lights");
        String html = mvc.perform(page("/things", guest("bob")))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Location"))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
                .andReturn().getResponse().getContentAsString();
        assertThat(html).contains("<h1>Test</h1>", "Ask the owner for access.",
                "href=\"https://auth.example.test/logout?next=http%3A%2F%2Flocalhost%2Fthings\"", "Sign out");
        // Not a dead end: the apps this person can open are one tap away.
        assertThat(html).contains("href=\"https://example.test/\"", "Open my apps");
        assertThat(html).doesNotContain("·", "&middot;", "&#183;");
        assertThat(html).contains("prefers-color-scheme:dark");
        Matcher sizes = Pattern.compile("font(?:-size)?:(\\d+)px").matcher(html);
        int found = 0;
        while (sizes.find()) {
            found++;
            assertThat(Integer.parseInt(sizes.group(1))).as("every text size").isGreaterThanOrEqualTo(16);
        }
        assertThat(found).isPositive();
        int media = html.indexOf("@media (hover:hover) and (pointer:fine){");
        assertThat(media).isPositive();
        assertThat(html.indexOf(":hover")).as("hover looks only inside the hover media query")
                .isGreaterThan(media);

        mvc.perform(api("/things", guest("bob")))
                .andExpect(status().isForbidden())
                .andExpect(content().json("{\"error\":\"no access\"}", JsonCompareMode.STRICT));
        mvc.perform(api("/nothing-here", guest("bob"))).andExpect(status().isForbidden());
        mvc.perform(api("/osmosis/me", guest("bob")))
                .andExpect(status().isForbidden())
                .andExpect(content().json("{\"error\":\"no access\"}", JsonCompareMode.STRICT));
        mvc.perform(api("/lobby", guest("bob"))).andExpect(status().isOk());
    }

    @Test
    void aCookieOsmosisAuthNoLongerAcceptsIsSignedInWithNothingInsteadOfLooping() throws Exception {
        AUTH.unauthorized("frank");
        mvc.perform(page("/things", guest("frank")))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Location"))
                .andExpect(content().string(containsString("Ask the owner for access.")));
    }

    @Test
    void theMeEndpointListsOnlyThisServicesPrivileges() throws Exception {
        AUTH.grant("carol", "test:view", "home-control:lights", "test:edit");
        mvc.perform(api("/osmosis/me", guest("carol")))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(content().json(
                        "{\"user\":\"carol\",\"owner\":false,\"privileges\":[\"test:edit\",\"test:view\"]}", JsonCompareMode.STRICT));
        mvc.perform(get("/osmosis/me")).andExpect(status().is3xxRedirection());
    }

    @Test
    void anOwnerStyleCookieOnSomeoneElsesNameIsNobody() throws Exception {
        AUTH.grant("mallory", "test:view", "test:edit");
        Cookie forged = new Cookie(SsoCookie.NAME, TestCookies.v1(KEY, "mallory", TestCookies.inAnHour()));
        mvc.perform(api("/things", forged))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", startsWith("https://auth.example.test/?next=")));
        mvc.perform(api("/things/whoami", forged)).andExpect(status().is3xxRedirection());
        assertThat(AUTH.hits("mallory")).isZero();
    }

    @Test
    void aGuestStyleCookieOnTheOwnersNameIsNobody() throws Exception {
        Cookie forged = guest("osmosis");
        mvc.perform(api("/things", forged)).andExpect(status().is3xxRedirection());
        mvc.perform(api("/osmosis/me", forged)).andExpect(status().is3xxRedirection());
        assertThat(AUTH.hits("osmosis")).isZero();
    }

    @Test
    void aPublicEndpointNeverAsksAboutTheGuest() throws Exception {
        AUTH.grant("gina", "test:view");
        mvc.perform(api("/things/open", guest("gina"))).andExpect(status().isOk());
        mvc.perform(api("/lobby", guest("gina"))).andExpect(status().isOk());
        assertThat(AUTH.hits("gina")).isZero();
        mvc.perform(api("/things", guest("gina"))).andExpect(status().isOk());
        assertThat(AUTH.hits("gina")).isEqualTo(1);
    }

    @Test
    void publicEndpointsAndPublicFilesNeedNoLogin() throws Exception {
        mvc.perform(get("/things/open")).andExpect(status().isOk()).andExpect(content().string("open"));
        mvc.perform(get("/lobby")).andExpect(status().isOk());
        mvc.perform(get("/favicon.svg")).andExpect(status().isNotFound());
        mvc.perform(get("/things")).andExpect(status().is3xxRedirection());
        mvc.perform(get("/lobby/back-room")).andExpect(status().is3xxRedirection());
        mvc.perform(get("/nothing-here")).andExpect(status().is3xxRedirection());
    }

    @Test
    void anEndpointThatNeverSaidWhoMayUseItIsRefusedEvenToTheOwner() throws Exception {
        // Added by hand after start-up, so the start-up check never saw it: only the request-time check is left.
        RequestMappingInfo info = RequestMappingInfo.paths("/late").methods(RequestMethod.GET)
                .options(mappings.getBuilderConfiguration()).build();
        mappings.registerMapping(info, new WallControllers.Undeclared(),
                WallControllers.Undeclared.class.getMethod("late"));
        try {
            mvc.perform(api("/late", owner()))
                    .andExpect(status().isForbidden())
                    .andExpect(content().string(not(containsString("late"))));
            mvc.perform(get("/late")).andExpect(status().is3xxRedirection());
        } finally {
            mappings.unregisterMapping(info);
        }
    }
}

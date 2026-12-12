package eu.osmosis.auth.core;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.hamcrest.Matchers.startsWith;

import eu.osmosis.auth.testapp.TestApp;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.junit.jupiter.api.AfterAll;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

/**
 * A service may open its whole site with {@code osmosis.auth.public-paths=/**}, or list API paths there.
 * A public path decides only for what is not a controller method (files, unmatched URLs); a controller
 * method that asks for a privilege still needs it, whatever pattern covers its URL.
 */
@SpringBootTest(classes = {TestApp.class, WallControllers.Things.class, WallControllers.Lobby.class},
        properties = "osmosis.auth.public-paths=/**")
@AutoConfigureMockMvc
class PublicPathsDoNotOpenHandlersTest {

    static final String KEY = "public-paths-key";

    static final FakeAuthServer AUTH = FakeAuthServer.start(KEY);

    @DynamicPropertySource
    static void lookup(DynamicPropertyRegistry registry) {
        registry.add("osmosis.auth.lookup-url", AUTH::url);
    }

    @AfterAll
    static void stop() {
        AUTH.close();
    }

    @Autowired private MockMvc mvc;

    @Test
    void aPrivilegedHandlerStillNeedsALoginUnderAPublicPattern() throws Exception {
        for (String path : new String[] {"/things", "/things/edit", "/lobby/back-room", "/osmosis/me"}) {
            mvc.perform(get(path))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(header().string("Location", startsWith("https://auth.example.test/?next=")));
        }
    }

    @Test
    void publicHandlersAndFilesStayOpen() throws Exception {
        mvc.perform(get("/things/open")).andExpect(status().isOk()).andExpect(content().string("open"));
        mvc.perform(get("/lobby")).andExpect(status().isOk());
        mvc.perform(get("/no-such-file.js")).andExpect(status().isNotFound());
    }

    @Test
    void theOwnerStillGetsIn() throws Exception {
        Cookie owner = new Cookie(SsoCookie.NAME, TestCookies.v1(KEY, "owner", TestCookies.inAnHour()));
        mvc.perform(get("/things").cookie(owner)).andExpect(status().isOk());
    }
}

package eu.osmosis.auth.core;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import eu.osmosis.auth.testapp.TestApp;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

/**
 * osmosis-auth is down and nothing is remembered about the cookie: nobody is signed in, owner included,
 * because only osmosis-auth can tell a real cookie from a forged one. Public endpoints stay open. The test
 * properties point the lookup at port 1, which refuses every connection. (A cookie osmosis-auth vouched
 * for before it went away keeps working: see {@code PrivilegeLookupTest}.)
 */
@SpringBootTest(classes = {TestApp.class, WallControllers.Things.class})
@AutoConfigureMockMvc
class LookupDownTest {

    static final String KEY = "lookup-down-key";

    @Autowired private MockMvc mvc;

    @Test
    void aGuestIsRefusedWhenOsmosisAuthCannotBeAsked() throws Exception {
        Cookie guest = new Cookie(SsoCookie.NAME, TestCookies.v2(KEY, "hana", TestCookies.inAnHour()));
        mvc.perform(get("/things").cookie(guest).accept(MediaType.TEXT_HTML))
                .andExpect(status().is3xxRedirection());
        mvc.perform(get("/things/open").cookie(guest)).andExpect(status().isOk());
    }

    @Test
    void anOwnersCookieNobodyVouchedForIsNotEnough() throws Exception {
        Cookie owner = new Cookie(SsoCookie.NAME, TestCookies.v1(KEY, "owner", TestCookies.inAnHour()));
        mvc.perform(get("/things").cookie(owner).accept(MediaType.TEXT_HTML)).andExpect(status().is3xxRedirection());
        mvc.perform(get("/things/open").cookie(owner)).andExpect(status().isOk());
    }
}

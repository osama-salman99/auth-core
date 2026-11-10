package eu.osmosis.auth.core;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import eu.osmosis.auth.testapp.TestApp;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.json.JsonCompareMode;
import org.springframework.test.web.servlet.MockMvc;

/**
 * osmosis-auth is down and nothing is remembered about the guest: the guest is refused, and the owner,
 * whose access never depends on that call, carries on as if nothing happened. The test properties point
 * the lookup at port 1, which refuses every connection.
 */
@SpringBootTest(classes = {TestApp.class, WallControllers.Things.class},
        properties = "SSO_SIGNING_KEY=" + LookupDownTest.KEY)
@AutoConfigureMockMvc
class LookupDownTest {

    static final String KEY = "lookup-down-key";

    @Autowired private MockMvc mvc;

    @Test
    void aGuestIsRefusedWhenOsmosisAuthCannotBeAsked() throws Exception {
        Cookie guest = new Cookie(SsoCookie.NAME, TestCookies.v2(KEY, "hana", TestCookies.inAnHour()));
        mvc.perform(get("/things").cookie(guest).accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Location"))
                .andExpect(content().json("{\"error\":\"no access\"}", JsonCompareMode.STRICT));
        mvc.perform(get("/things/open").cookie(guest)).andExpect(status().isOk());
    }

    @Test
    void theOwnerIsUnaffected() throws Exception {
        Cookie owner = new Cookie(SsoCookie.NAME, TestCookies.v1(KEY, "osmosis", TestCookies.inAnHour()));
        mvc.perform(get("/things").cookie(owner)).andExpect(status().isOk()).andExpect(content().string("things"));
        mvc.perform(get("/things/edit").cookie(owner)).andExpect(status().isOk());
    }
}

package eu.osmosis.auth.core;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import eu.osmosis.auth.testapp.TestApp;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * A service may share an endpoint with one other site under the domain through {@code @CrossOrigin}. For anything but a
 * plain GET the browser first asks with an OPTIONS request that carries no cookie, so the wall must answer that
 * from the endpoint's own annotation instead of sending it to the login — otherwise the shared POST can never be
 * made. Without {@code http.cors()} this asserts a redirect.
 */
@SpringBootTest(classes = {TestApp.class, CorsPreflightTest.Shared.class})
@AutoConfigureMockMvc
class CorsPreflightTest {

    @RestController
    @RequiresPrivilege("test:view")
    static class Shared {
        @CrossOrigin(origins = "https://other.example.test", allowCredentials = "true")
        @PostMapping("/shared")
        String shared() {
            return "ok";
        }
    }

    @Autowired private MockMvc mvc;

    @Test
    void thePreflightOfASharedEndpointIsAnsweredWithoutALogin() throws Exception {
        mvc.perform(options("/shared")
                        .header("Origin", "https://other.example.test")
                        .header("Access-Control-Request-Method", "POST")
                        .header("Access-Control-Request-Headers", "content-type,x-xsrf-token"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "https://other.example.test"))
                .andExpect(header().string("Access-Control-Allow-Credentials", "true"));
    }

    @Test
    void thePreflightFromAnyOtherSiteIsRefused() throws Exception {
        mvc.perform(options("/shared")
                        .header("Origin", "https://evil.example")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
    }
}

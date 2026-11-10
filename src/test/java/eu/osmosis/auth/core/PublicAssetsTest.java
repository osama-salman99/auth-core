package eu.osmosis.auth.core;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import eu.osmosis.auth.testapp.TestApp;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

/**
 * The launcher and the health dashboard show every app's logo and colour by loading that app's own
 * favicon and brand.css, so a signed-out request for them must not be sent to the login page. The
 * test app serves neither file, so getting past the wall shows up as a 404 rather than a redirect.
 */
@SpringBootTest(classes = TestApp.class)
@AutoConfigureMockMvc
class PublicAssetsTest {

    @Autowired private MockMvc mvc;

    @Test
    void theAppsIconsAndColourAreReadableWithoutSigningIn() throws Exception {
        for (String path : new String[] {"/brand.css", "/favicon.svg", "/apple-touch-icon.png"}) {
            mvc.perform(get(path)).andExpect(status().isNotFound());
        }
    }
}

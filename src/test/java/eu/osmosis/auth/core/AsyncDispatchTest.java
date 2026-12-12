package eu.osmosis.auth.core;

import static org.assertj.core.api.Assertions.assertThat;

import eu.osmosis.auth.testapp.TestApp;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.concurrent.Callable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.context.SpringBootTest;
import org.junit.jupiter.api.AfterAll;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

/**
 * A live stream or a delayed answer is finished on a second pass through the filters (Spring's async dispatch), and
 * the wall checks that pass too. The cookie filter used to skip it, so the pass looked signed out: a delayed answer
 * was refused, and every stream that ended logged {@code AuthorizationDeniedException: Access Denied} — two a time
 * on Home Control, whose page holds two streams open.
 */
@SpringBootTest(classes = {TestApp.class, AsyncDispatchTest.Async.class},
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class AsyncDispatchTest {

    static final String KEY = "async-dispatch-test-key";

    static final FakeAuthServer AUTH = FakeAuthServer.start(KEY);

    @DynamicPropertySource
    static void lookup(DynamicPropertyRegistry registry) {
        registry.add("osmosis.auth.lookup-url", AUTH::url);
    }

    @AfterAll
    static void stop() {
        AUTH.close();
    }

    @RestController
    @RequiresPrivilege("test:view")
    static class Async {
        @GetMapping("/stream")
        SseEmitter stream() {
            var emitter = new SseEmitter();
            Thread.startVirtualThread(() -> {
                try {
                    emitter.send("hello");
                    emitter.complete();
                } catch (Exception e) {
                    emitter.completeWithError(e);
                }
            });
            return emitter;
        }

        @GetMapping("/later")
        Callable<String> later() {
            return () -> "done";
        }
    }

    @LocalServerPort private int port;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpResponse<String> get(String path, boolean signedIn) throws Exception {
        var req = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
        if (signedIn) {
            req.header("Cookie", SsoCookie.NAME + "="
                    + SsoCookie.mint(KEY, "owner", Instant.now().getEpochSecond() + 3600));
        }
        return http.send(req.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void aSignedInStreamEndsWithoutAnAccessDenied(CapturedOutput output) throws Exception {
        var res = get("/stream", true);

        assertThat(res.statusCode()).isEqualTo(200);
        // Spring 7.0 wrote "data:hello", 7.1 writes "data: hello"; a stream reader takes both the same.
        assertThat(res.body()).containsPattern("data: ?hello");
        // The end-of-stream pass runs just after the body is sent; give it a moment to log.
        Thread.sleep(500);
        assertThat(output.getAll()).doesNotContain("Access Denied");
    }

    @Test
    void aSignedInDelayedAnswerIsDelivered() throws Exception {
        var res = get("/later", true);

        assertThat(res.statusCode()).isEqualTo(200);
        assertThat(res.body()).isEqualTo("done");
    }

    @Test
    void aStreamWithoutALoginIsStillSentToTheLogin() throws Exception {
        var res = get("/stream", false);

        assertThat(res.statusCode()).isEqualTo(302);
        assertThat(res.body()).doesNotContain("hello");
    }
}

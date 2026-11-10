package eu.osmosis.auth.core;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

/** The endpoints the wall tests knock on. The test app's privilege prefix is {@code test}. */
final class WallControllers {

    private WallControllers() {}

    /** Needs {@code test:view} unless a method says otherwise. */
    @RestController
    @RequiresPrivilege("test:view")
    static class Things {
        @GetMapping("/things")
        String list() {
            return "things";
        }

        @RequiresPrivilege("test:edit")
        @GetMapping("/things/edit")
        String edit() {
            return "edit";
        }

        @RequiresPrivilege({"test:edit", "test:admin"})
        @GetMapping("/things/either")
        String either() {
            return "either";
        }

        @RequiresPrivilege("test:*")
        @GetMapping("/things/any")
        String any() {
            return "any";
        }

        @PublicEndpoint
        @GetMapping("/things/open")
        String open() {
            return "open";
        }

        /** Who the app sees: the name and every authority, so a test can look for ROLE_ADMIN. */
        @GetMapping("/things/whoami")
        String whoami(Authentication auth) {
            return auth.getName() + " " + auth.getAuthorities();
        }

        /** A path variable, which only works if the wall's own handler lookup left the request alone. */
        @GetMapping("/things/{id}")
        String one(@PathVariable("id") String id) {
            return "thing " + id;
        }
    }

    /** Open to anyone unless a method says otherwise. */
    @RestController
    @PublicEndpoint
    static class Lobby {
        @GetMapping("/lobby")
        String lobby() {
            return "lobby";
        }

        @RequiresPrivilege("test:edit")
        @GetMapping("/lobby/back-room")
        String backRoom() {
            return "back room";
        }
    }

    /** Registered by hand after start-up, so the start-up check never saw it. */
    static class Undeclared {
        public String late() {
            return "late";
        }
    }
}

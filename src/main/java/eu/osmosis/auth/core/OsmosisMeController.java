package eu.osmosis.auth.core;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * {@code GET /osmosis/me}: who is signed in and what they may do in this service, so a page can hide
 * what its user cannot use. Only this service's privileges are listed (the owner gets {@code ["*"]});
 * reaching it needs any privilege of this service.
 */
@RestController
class OsmosisMeController {

    private final String service;

    OsmosisMeController(String service) {
        this.service = service;
    }

    @GetMapping(value = "/osmosis/me", produces = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Map<String, Object>> me() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        boolean owner = auth instanceof OsmosisAuthentication o && o.isOwner();
        List<String> mine = owner ? List.of(Privileges.ALL)
                : Privileges.of(auth).stream().filter(p -> p.startsWith(service + ":")).sorted().toList();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("user", auth == null ? null : auth.getName());
        body.put("owner", owner);
        body.put("privileges", mine);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}

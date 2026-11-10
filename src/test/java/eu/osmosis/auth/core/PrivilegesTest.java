package eu.osmosis.auth.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;

class PrivilegesTest {

    @Test
    void theStarHoldsEverything() {
        Set<String> owner = Set.of("*");
        for (String r : new String[] {"home-control:lights", "test:*", "anything:else"}) {
            assertThat(Privileges.matches(owner, r)).as(r).isTrue();
        }
    }

    @Test
    void aRequiredXStarIsMetByAnyPrivilegeOfX() {
        Set<String> held = Set.of("home-control:lights");
        assertThat(Privileges.matches(held, "home-control:*")).isTrue();
        assertThat(Privileges.matches(held, "home:*")).isFalse();
        assertThat(Privileges.matches(held, "home-control-x:*")).isFalse();
        assertThat(Privileges.matches(held, "cart:*")).isFalse();
        assertThat(Privileges.matches(Set.of("home-control:"), "home-control:*")).isFalse();
        assertThat(Privileges.matches(held, ":*")).isFalse();
    }

    @Test
    void anythingElseNeedsTheExactName() {
        Set<String> held = Set.of("home-control:lights");
        assertThat(Privileges.matches(held, "home-control:lights")).isTrue();
        assertThat(Privileges.matches(held, "home-control:light")).isFalse();
        assertThat(Privileges.matches(held, "home-control:lights-all")).isFalse();
        assertThat(Privileges.matches(held, "*")).isFalse();
        assertThat(Privileges.matches(held, "")).isFalse();
        assertThat(Privileges.matches(held, null)).isFalse();
        assertThat(Privileges.matches(null, "home-control:lights")).isFalse();
    }

    @Test
    void nobodySignedInHoldsNothing() {
        assertThat(Privileges.has(null, "test:view")).isFalse();
        var anonymous = new AnonymousAuthenticationToken("k", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
        assertThat(Privileges.has(anonymous, "test:view")).isFalse();
        assertThat(Privileges.of(anonymous)).isEmpty();
    }

    @Test
    void otherSignInsCountOnlyTheirPrivilegeShapedAuthorities() {
        var other = UsernamePasswordAuthenticationToken.authenticated("x", null,
                AuthorityUtils.createAuthorityList("ROLE_ADMIN", "test:view", "Weird"));
        assertThat(Privileges.of(other)).containsExactly("test:view");
    }

    @Test
    void theOwnerHoldsStarAndIsTheOnlyAdmin() {
        OsmosisAuthentication owner = OsmosisAuthentication.owner("osmosis", 4102444800L);
        assertThat(owner.privileges()).containsExactly("*");
        assertThat(names(owner.getAuthorities())).containsExactlyInAnyOrder("*", "ROLE_ADMIN");
        assertThat(owner.getName()).isEqualTo("osmosis");
        assertThat(owner.isOwner()).isTrue();
    }

    @Test
    void aGuestHoldsOnlyWhatTheLookupSaysAndIsNeverAnAdmin() {
        try (FakeAuthServer auth = FakeAuthServer.start()) {
            auth.grant("alice", "home-control:lights", "ROLE_ADMIN", "*");
            PrivilegeLookup lookup = new PrivilegeLookup(auth.url());
            long exp = TestCookies.inAnHour();
            OsmosisAuthentication guest = OsmosisAuthentication.guest("alice", exp,
                    TestCookies.v2("k", "alice", exp), lookup);
            assertThat(names(guest.getAuthorities())).containsExactly("home-control:lights");
            assertThat(guest.isOwner()).isFalse();
            assertThat(guest.getName()).isEqualTo("alice");
            assertThat(guest.getPrincipal()).isEqualTo("alice");
            assertThat(guest.getCredentials()).isNull();
            assertThat(guest.toString()).doesNotContain(TestCookies.v2("k", "alice", exp));
        }
    }

    @Test
    void aSignInCannotBeMarkedValidFromOutside() {
        OsmosisAuthentication owner = OsmosisAuthentication.owner("osmosis", 4102444800L);
        assertThatThrownBy(() -> owner.setAuthenticated(true)).isInstanceOf(IllegalArgumentException.class);
        owner.setAuthenticated(false);
        assertThat(Privileges.has(owner, "test:view")).isFalse();
    }

    private static List<String> names(java.util.Collection<? extends GrantedAuthority> authorities) {
        return authorities.stream().map(GrantedAuthority::getAuthority).toList();
    }
}

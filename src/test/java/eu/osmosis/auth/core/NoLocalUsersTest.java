package eu.osmosis.auth.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import eu.osmosis.auth.testapp.TestApp;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;

/**
 * The shared login is the only way in: an app holds no user of its own, so Spring never makes up a
 * "generated security password" and writes it to the log at every start.
 */
@SpringBootTest(classes = TestApp.class)
class NoLocalUsersTest {

    @Autowired private ApplicationContext context;

    @Test
    void noGeneratedUserExists() {
        assertThat(context.getBeansOfType(InMemoryUserDetailsManager.class)).isEmpty();
        UserDetailsService users = context.getBean(UserDetailsService.class);
        assertThatThrownBy(() -> users.loadUserByUsername("user")).isInstanceOf(UsernameNotFoundException.class);
    }
}

package eu.osmosis.auth.core;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

/**
 * Putting auth-core on the classpath is the whole integration: this auto-configuration installs the
 * shared SSO wall, so a service gets the fleet login with no code and no config.
 *
 * <p>Consumed two ways — directly by services that only need the login (media-app, home-app,
 * session-controller's Java successors…), and transitively by crawler-core, which depends on
 * auth-core so every crawler keeps the same wall it always had.
 */
@AutoConfiguration(beforeName = "org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration")
@Import({ForwardedHeadersConfig.class, SsoSecurityConfig.class})
public class AuthCoreAutoConfiguration {

    /**
     * The fleet login is the only way in, so an app knows no user of its own. Without this Spring makes
     * one up with a random password at every start and writes that password to the log; nothing accepts
     * it, but it should not exist at all.
     */
    @Bean
    @ConditionalOnMissingBean(UserDetailsService.class)
    UserDetailsService osmosisNoLocalUsers() {
        return name -> {
            throw new UsernameNotFoundException("the example.test login is the only way in");
        };
    }
}

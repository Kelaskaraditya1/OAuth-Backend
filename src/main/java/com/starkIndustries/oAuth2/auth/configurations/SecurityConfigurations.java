package com.starkIndustries.oAuth2.auth.configurations;

import com.starkIndustries.oAuth2.auth.filter.JwtFilter;
import com.starkIndustries.oAuth2.auth.service.OAuth2SuccessHandler;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.io.IOException;
import java.util.Arrays;

@Slf4j
@EnableWebSecurity
@Configuration
public class SecurityConfigurations {

    @Autowired
    public UserDetailsService userDetailsService;

    @Autowired
    public JwtFilter jwtFilter;

    @Bean
    public BCryptPasswordEncoder getPasswordEncoder(){
        return new BCryptPasswordEncoder(12);
    }

    @Autowired
    public OAuth2SuccessHandler oAuth2SuccessHandler;

    @Bean
    public SecurityFilterChain getSecurityFilterChain(HttpSecurity httpSecurity){

        return httpSecurity.csrf(csrf->csrf.disable())
                .cors(cors->cors.configurationSource(getCorsConfigurationSource()))
                .authorizeHttpRequests(
                        request->request.requestMatchers(
                                        "/auth/**",
                                        "/oauth2/**",
                                        "/login/oauth2/**"
                                ).permitAll()
                                .anyRequest()
                                .authenticated()
                )
                .exceptionHandling(exception -> exception
                    .authenticationEntryPoint((request, response, authException) -> {
                        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                        response.setContentType("application/json");
                        response.getWriter().write(
                            "{\"status\": \"UNAUTHORIZED\", \"statusCode\": 401, \"message\": \"" 
                            + authException.getMessage() + "\"}"
                        );
                    })
                )
                .sessionManagement(session->session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )
                .authenticationProvider(getAuthenticationProvider())
                .addFilterBefore(this.jwtFilter, UsernamePasswordAuthenticationFilter.class)
                .oauth2Login(
                    oauth->oauth
                    .successHandler(this.oAuth2SuccessHandler)
                    .failureHandler(
                        new AuthenticationFailureHandler() {

                            @Override
                            public void onAuthenticationFailure(HttpServletRequest request,
                                    HttpServletResponse response, AuthenticationException exception)
                                    throws IOException, ServletException {
                                        log.error("OAuth Client error: "+exception.getMessage());
                                        // Redirect to React with error
                                        response.sendRedirect("http://localhost:3000/login?error=oauth_failed&message=" 
                                            + java.net.URLEncoder.encode(exception.getMessage(), "UTF-8"));
                            }
                            
                        }
                    )
                )
                .build();

    }

    @Bean
    public AuthenticationProvider getAuthenticationProvider(){
        try{
            DaoAuthenticationProvider daoAuthenticationProvider = new DaoAuthenticationProvider(userDetailsService);
            daoAuthenticationProvider.setPasswordEncoder(getPasswordEncoder());
            return daoAuthenticationProvider;
        }catch (Exception e){
            e.printStackTrace();
            log.info("Error: {}",e.getLocalizedMessage());
        }
        return null;
    }

    @Bean
    public AuthenticationManager getAuthenticationManager(AuthenticationConfiguration authenticationConfiguration){
        try{
            return authenticationConfiguration.getAuthenticationManager();
        }catch (Exception e){
            e.printStackTrace();
            log.info("Error: {}",e.getLocalizedMessage());
        }
        return null;
    }

    @Bean
    public CorsConfigurationSource getCorsConfigurationSource(){

        CorsConfiguration corsConfiguration = new CorsConfiguration();

        corsConfiguration.setAllowedOrigins(
                Arrays.asList(
                        "http://localhost:3000"
                )
        );

        corsConfiguration.setAllowedMethods(
                Arrays.asList(
                        "GET","POST","PUT","DELETE","OPTIONS"
                )
        );

        corsConfiguration.setAllowCredentials(true);
        corsConfiguration.setAllowedHeaders(
                Arrays.asList("*")
        );

        corsConfiguration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource urlBasedCorsConfigurationSource = new UrlBasedCorsConfigurationSource();
        urlBasedCorsConfigurationSource.registerCorsConfiguration("/**",corsConfiguration);

        return urlBasedCorsConfigurationSource;
    }
}

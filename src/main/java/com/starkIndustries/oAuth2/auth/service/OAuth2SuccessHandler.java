package com.starkIndustries.oAuth2.auth.service;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import com.starkIndustries.oAuth2.auth.dto.response.LoginResponse;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

@Component
@Slf4j
public class OAuth2SuccessHandler implements AuthenticationSuccessHandler {

    @Autowired
    @Lazy
    public AuthenticationService authenticationService;

    // Frontend URL - can be configured via application.properties
    private static final String FRONTEND_CALLBACK_URL = "http://localhost:3000/oauth-callback";

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication) throws IOException, ServletException {

        try {
            OAuth2AuthenticationToken oAuth2AuthenticationToken = (OAuth2AuthenticationToken) authentication;
            OAuth2User oAuth2User = (OAuth2User) authentication.getPrincipal();
            String providerId = oAuth2AuthenticationToken.getAuthorizedClientRegistrationId();

            log.info("OAuth2 login successful for provider: {}", providerId);

            ResponseEntity<LoginResponse> loginResponse = this.authenticationService.handleOAuthLogin(oAuth2User, providerId);

            if (loginResponse.getBody() != null && loginResponse.getBody().getJwtToken() != null) {
                String jwtToken = loginResponse.getBody().getJwtToken();
                
                // Redirect to React app with token as query parameter
                String redirectUrl = FRONTEND_CALLBACK_URL + "?token=" + URLEncoder.encode(jwtToken, StandardCharsets.UTF_8);
                log.info("Redirecting to frontend: {}", FRONTEND_CALLBACK_URL);
                
                response.sendRedirect(redirectUrl);
            } else {
                log.error("OAuth2 login failed: No JWT token generated");
                response.sendRedirect(FRONTEND_CALLBACK_URL + "?error=no_token");
            }
            
        } catch (Exception e) {
            log.error("OAuth2 login error: {}", e.getMessage(), e);
            String errorMessage = URLEncoder.encode(e.getMessage(), StandardCharsets.UTF_8);
            response.sendRedirect(FRONTEND_CALLBACK_URL + "?error=oauth_failed&message=" + errorMessage);
        }
    }
}


package com.starkIndustries.oAuth2.auth.filter;

import com.starkIndustries.oAuth2.auth.service.JwtService;
import com.starkIndustries.oAuth2.auth.service.MyUserDetailsService;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.security.SignatureException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@Slf4j
public class JwtFilter extends OncePerRequestFilter {

    @Autowired
    public JwtService jwtService;

    @Autowired
    public MyUserDetailsService myUserDetailsService;

    /**
     * Skip JWT validation for public paths:
     * - /auth/** (login, signup, greetings)
     * - /oauth2/** (OAuth authorization endpoints)
     * - /login/oauth2/** (OAuth callback endpoints)
     */
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getServletPath();
        return path.startsWith("/auth/") || 
               path.startsWith("/auth") ||
               path.startsWith("/oauth2/") ||
               path.startsWith("/login/oauth2/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {

        String authHeader = request.getHeader("Authorization");
        String username = null;
        String jwtToken = null;

        // Check if Authorization header is present and starts with "Bearer "
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        jwtToken = authHeader.substring(7);

        // Defensive check for invalid token values
        if (jwtToken == null || jwtToken.isEmpty() || 
            jwtToken.equals("null") || jwtToken.equals("undefined") ||
            jwtToken.trim().isEmpty()) {
            log.warn("Invalid JWT token value received: '{}'", jwtToken);
            filterChain.doFilter(request, response);
            return;
        }

        try {
            username = this.jwtService.extractUserName(jwtToken);
        } catch (MalformedJwtException e) {
            log.warn("Malformed JWT token: {}", e.getMessage());
            filterChain.doFilter(request, response);
            return;
        } catch (ExpiredJwtException e) {
            log.warn("Expired JWT token: {}", e.getMessage());
            filterChain.doFilter(request, response);
            return;
        } catch (SignatureException e) {
            log.warn("Invalid JWT signature: {}", e.getMessage());
            filterChain.doFilter(request, response);
            return;
        } catch (Exception e) {
            log.warn("JWT validation failed: {}", e.getMessage());
            filterChain.doFilter(request, response);
            return;
        }

        if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            log.debug("Authenticating user: {}", username);
            UserDetails userDetails = this.myUserDetailsService.loadUserByUsername(username);
            
            if (userDetails != null && this.jwtService.validateToken(jwtToken, userDetails)) {
                UsernamePasswordAuthenticationToken authenticationToken = 
                    new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
                authenticationToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authenticationToken);
            }
        }

        filterChain.doFilter(request, response);
    }
}


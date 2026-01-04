package com.starkIndustries.oAuth2.auth.service;

import com.starkIndustries.oAuth2.auth.dto.request.LoginRequest;
import com.starkIndustries.oAuth2.auth.dto.request.SignupRequest;
import com.starkIndustries.oAuth2.auth.dto.response.LoginResponse;
import com.starkIndustries.oAuth2.auth.dto.response.SignupResponse;
import com.starkIndustries.oAuth2.auth.enums.AuthTypes;
import com.starkIndustries.oAuth2.auth.models.UserPrinciple;
import com.starkIndustries.oAuth2.auth.models.Users;
import com.starkIndustries.oAuth2.auth.repository.AuthenticationRepository;
import com.starkIndustries.oAuth2.auth.utils.AuthUtils;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import java.util.UUID;

@Service
@Slf4j
public class AuthenticationService {

    @Autowired
    public AuthenticationRepository authenticationRepository;

    @Autowired
    public BCryptPasswordEncoder bCryptPasswordEncoder;

    @Autowired
    public AuthenticationManager authenticationManager;

    @Autowired
    public JwtService jwtService;

    @Autowired
    public AuthUtils authUtils;

    public Object signup(SignupRequest signupRequest){

        if(signupRequest!=null){

                if(this.authenticationRepository.existsByEmail(signupRequest.getEmail()))
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Email already taken");

                if(this.authenticationRepository.existsByContact(signupRequest.getContact()))
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Contact already taken");

                if(this.authenticationRepository.existsByUsername(signupRequest.getUsername()))
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Username already taken");

            Users users3 = Users.builder()
                    .user_id(UUID.randomUUID().toString())
                    .name(signupRequest.getName())
                    .username(signupRequest.getUsername())
                    .email(signupRequest.getEmail())
                    .contact(signupRequest.getContact())
                    .password(this.bCryptPasswordEncoder.encode(signupRequest.getPassword()))
                    .authTypes(signupRequest.getAuthTypes())
                    .build();

            this.authenticationRepository.save(users3); 

            SignupResponse signupResponse = SignupResponse.builder()
                    .users(users3)
                    .jwtToken(this.jwtService.getJwtToken(users3))
                    .build();

            return signupResponse;
        }

            return "Signup request is null";

    }

    public Object login(LoginRequest loginRequest){

        String errorMessage = "";

        if (loginRequest!=null){

            Authentication authentication = this.authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(
                    loginRequest.getUsername(),
                    loginRequest.getPassword()
            ));

            if(authentication.isAuthenticated()){

                UserPrinciple userPrinciple = (UserPrinciple) authentication.getPrincipal();

                Users users = userPrinciple.users;

                LoginResponse loginResponse = LoginResponse.builder()
                        .users(users)
                        .jwtToken(this.jwtService.getJwtToken(users))
                        .build();

                return loginResponse;
            }

        }

        return errorMessage = "Login request is null";
    }

        public ResponseEntity<LoginResponse> handleOAuthLogin(OAuth2User oAuth2User, String authType){

        AuthTypes authTypes = this.authUtils.getAuthTypes(authType);
        String providerId = this.authUtils.getProviderId(oAuth2User, authType);

        String email =  oAuth2User.getAttribute("email").toString();

        Users oAuthUser = this.authenticationRepository.findByProviderIdAndAuthTypes(providerId,authTypes).orElse(null);

        Users emailUser = this.authenticationRepository.findAll()
        .stream()
        .filter(user-> user.getEmail().equals(email))
        .findFirst()
        .orElse(null);

        Users users = null;

        if(oAuthUser != null){
                // User found by providerId - this is a returning OAuth user, allow login
                oAuthUser.setEmail(email); // Update email in case it changed
                users = this.authenticationRepository.save(oAuthUser);
                log.info("OAuth login successful for existing user: {}", users.getUsername());
        } else if(emailUser != null) {
                // User exists with this email - check if same auth type
                if(emailUser.getAuthTypes() == authTypes) {
                        // Same auth type (e.g., GOOGLE) - allow login and update providerId if needed
                        emailUser.setProviderId(providerId);
                        users = this.authenticationRepository.save(emailUser);
                        log.info("OAuth login successful, updated providerId for user: {}", users.getUsername());
                } else {
                        // Different auth type - user registered with email/password but trying Google, block this
                        log.warn("OAuth login blocked - email {} exists with different auth type: {}", email, emailUser.getAuthTypes());
                        throw new BadCredentialsException("User already exists with auth type: " + emailUser.getAuthTypes() + 
                                ". Please login with " + emailUser.getAuthTypes() + " instead.");
                }
        } else {
                // New user - create account via OAuth
                SignupRequest signupRequest = this.authUtils.getSignupDetails(oAuth2User, authType);
                log.info("Creating new OAuth user: {}", signupRequest);
                SignupResponse signupResponse = (SignupResponse) signup(signupRequest);
                users = signupResponse.getUsers();
                log.info("New OAuth user created: {}", users.getUsername());
        }

        LoginResponse loginResponse = LoginResponse.builder()
        .users(users)
        .jwtToken(this.jwtService.getJwtToken(users))
        .build();

        return ResponseEntity.status(HttpStatus.OK).body(loginResponse);
         
    }


}

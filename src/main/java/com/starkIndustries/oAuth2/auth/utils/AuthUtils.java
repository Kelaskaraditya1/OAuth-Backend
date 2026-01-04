package com.starkIndustries.oAuth2.auth.utils;

import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Component;
import com.starkIndustries.oAuth2.auth.dto.request.SignupRequest;
import com.starkIndustries.oAuth2.auth.enums.AuthTypes;

@Component
public class AuthUtils {

    public AuthTypes getAuthTypes(String registrationId){

        return switch(registrationId.toLowerCase()){

            case "google" -> AuthTypes.GOOGLE;
            case "github" -> AuthTypes.GITHUB;

            default-> throw new IllegalArgumentException("UnSupported Oauth Type:"+registrationId);

        };
    }

    public String getProviderId(OAuth2User oAuth2User,String registrationId){

        String providerId = switch(registrationId.toLowerCase()){
            case "google" -> oAuth2User.getAttribute("sub");
            case "github" -> oAuth2User.getAttribute("id").toString();

            default -> throw new IllegalArgumentException("Un Supported Registration Id: "+registrationId);
        };

        if(providerId==null || providerId.isBlank() || providerId.isEmpty())
            throw new IllegalArgumentException("Could not get Provider Id , check the key attribute");

        return providerId;
    }

    public SignupRequest getSignupDetails(OAuth2User oAuth2User, String registrationId){

        SignupRequest signupRequest = null;

        switch(registrationId.toLowerCase()){
            case "google" -> {
                signupRequest = SignupRequest.builder()
                .name(oAuth2User.getAttribute("name"))
                .username(oAuth2User.getAttribute("email").toString().split("@gmail.com")[0])
                .email(oAuth2User.getAttribute("email"))
                .contact(null)
                .authTypes(AuthTypes.GOOGLE)
                .password(null)
                .build();
            }
        };

        return signupRequest;
    }

}

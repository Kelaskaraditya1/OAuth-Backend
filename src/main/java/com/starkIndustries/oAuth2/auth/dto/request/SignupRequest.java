package com.starkIndustries.oAuth2.auth.dto.request;

import com.starkIndustries.oAuth2.auth.enums.AuthTypes;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class SignupRequest {

    private String name;
    private String contact;
    private String email;
    private String username;
    private AuthTypes authTypes;
    private String password;

}

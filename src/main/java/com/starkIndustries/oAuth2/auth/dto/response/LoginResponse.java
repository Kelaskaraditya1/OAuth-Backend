package com.starkIndustries.oAuth2.auth.dto.response;

import com.starkIndustries.oAuth2.auth.models.Users;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class LoginResponse {

    private Users users;
    private String jwtToken;

}

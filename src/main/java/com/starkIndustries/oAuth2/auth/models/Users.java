package com.starkIndustries.oAuth2.auth.models;

import com.starkIndustries.oAuth2.auth.enums.AuthTypes;

import jakarta.persistence.*;
import lombok.*;

@Entity
@Table(name = "users")
@Data
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class Users {

    @Id
    private String user_id;

    private String name;

    private String contact;

    private String email;

    private String username;

    private String password;

    private String providerId;

    @Enumerated(EnumType.STRING)
    private AuthTypes authTypes;

}

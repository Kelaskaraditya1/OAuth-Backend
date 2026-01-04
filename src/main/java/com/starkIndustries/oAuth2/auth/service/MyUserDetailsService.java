package com.starkIndustries.oAuth2.auth.service;

import com.starkIndustries.oAuth2.auth.models.UserPrinciple;
import com.starkIndustries.oAuth2.auth.models.Users;
import com.starkIndustries.oAuth2.auth.repository.AuthenticationRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Component;
import org.springframework.stereotype.Service;

@Component
@Service
public class MyUserDetailsService implements UserDetailsService {

    @Autowired
    public AuthenticationRepository authenticationRepository;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {

        Users users = this.authenticationRepository.findByUsernameOrEmail(username,username)
                .orElseThrow(
                        ()->new UsernameNotFoundException("User not found with username or email: "+username)
                );

        if(users != null){
            UserPrinciple userPrinciple = new UserPrinciple(users);
            return userPrinciple;
        }
        return null;
    }
}

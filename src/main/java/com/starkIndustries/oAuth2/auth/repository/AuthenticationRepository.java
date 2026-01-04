package com.starkIndustries.oAuth2.auth.repository;

import com.starkIndustries.oAuth2.auth.enums.AuthTypes;
import com.starkIndustries.oAuth2.auth.models.Users;

import io.lettuce.core.dynamic.annotation.Param;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface AuthenticationRepository extends JpaRepository<Users, String> {
    
    Optional<Users> findByUsernameOrEmail(String username, String email);
    
    @Query("SELECT CASE WHEN COUNT(u)>0 THEN true ELSE false END FROM Users u WHERE u.username = :username")
    boolean existsByUsername(@Param("username") String username);
    
    @Query("SELECT CASE WHEN COUNT(u)>0 THEN true ELSE false END FROM Users u WHERE u.email = :email")
    boolean existsByEmail(@Param("email") String email);
    
    @Query("SELECT CASE WHEN COUNT(u)>0 THEN true ELSE false END FROM Users u WHERE u.contact = :contact")
    boolean existsByContact(@Param("contact") String contact);

    Optional<Users> findByProviderIdAndAuthTypes(String providerId, AuthTypes authType);
}


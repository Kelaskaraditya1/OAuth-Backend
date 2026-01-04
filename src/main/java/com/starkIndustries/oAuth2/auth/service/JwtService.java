package com.starkIndustries.oAuth2.auth.service;

import com.starkIndustries.oAuth2.auth.models.Users;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

@Slf4j
@Service
public class JwtService {

    @Value("${jwt.secret}")
    private String secretKey;

    @Value("${jwt.expiration}")
    private long jwtExpiration;


//    public JwtService(){
//        try {
//            KeyGenerator keyGenerator = KeyGenerator.getInstance("HmacSHA256");
//            SecretKey secretKey1 = keyGenerator.generateKey();
//            secretKey= Base64.getEncoder().encodeToString(secretKey1.getEncoded());
//        }catch (Exception e){
//            e.printStackTrace();
//            log.info("Error:{}",e.getLocalizedMessage());
//        }
//
//    }

    public String getJwtToken(Users users){

        Map<String,Object> claims = new HashMap<>();

        claims.put(com.starkIndustries.oAuth2.keys.Keys.USER_ID,users.getUser_id());
        claims.put(com.starkIndustries.oAuth2.keys.Keys.USERNAME,users.getUsername());
        claims.put(com.starkIndustries.oAuth2.keys.Keys.EMAIL,users.getEmail());

        return Jwts.builder()
                .claims()
                .add(claims)
                .subject(users.getUsername())
                .and()
                .signWith(getKey())
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis()+(1000*60*60*24*30L)))
                .compact();
    }

    public SecretKey getKey(){
        byte[] byteKey = Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(byteKey);
    }

    public String extractUserName(String token) {
        // extract the username from jwt token
        return extractClaim(token, Claims::getSubject);
    }

    public  <T> T extractClaim(String token, Function<Claims, T> claimResolver) {
        final Claims claims = extractAllClaims(token);
        return claimResolver.apply(claims);
    }

    public Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public boolean validateToken(String token, UserDetails userDetails) {
        final String userName = extractUserName(token);
        return (userName.equals(userDetails.getUsername()) && !isTokenExpired(token));
    }

    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }


}

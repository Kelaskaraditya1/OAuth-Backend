    package com.starkIndustries.oAuth2.auth.controller;

    import com.starkIndustries.oAuth2.auth.dto.request.LoginRequest;
    import com.starkIndustries.oAuth2.auth.dto.request.SignupRequest;
    import com.starkIndustries.oAuth2.auth.dto.response.LoginResponse;
    import com.starkIndustries.oAuth2.auth.dto.response.SignupResponse;
    import com.starkIndustries.oAuth2.auth.models.UserPrinciple;
    import com.starkIndustries.oAuth2.auth.models.Users;
    import com.starkIndustries.oAuth2.auth.service.AuthenticationService;
    import com.starkIndustries.oAuth2.auth.service.JwtService;
    import com.starkIndustries.oAuth2.keys.Keys;
    import org.springframework.beans.factory.annotation.Autowired;
    import org.springframework.http.HttpStatus;
    import org.springframework.http.ResponseEntity;
    import org.springframework.security.core.annotation.AuthenticationPrincipal;
    import org.springframework.security.core.userdetails.User;
    import org.springframework.web.bind.annotation.*;

    import java.util.HashMap;
    import java.util.Map;

    @RestController
    @RequestMapping("/auth")
    public class AuthController {

        @Autowired
        public AuthenticationService authenticationService;

        @Autowired
        public JwtService jwtService;

        @GetMapping("/greetings")
        public ResponseEntity<?> greetings(){

            Map<String,Object> response = new HashMap<>();

            response.put(Keys.TIMESTAMP,System.currentTimeMillis());
            response.put(Keys.STATUS, HttpStatus.OK.name());
            response.put(Keys.STATUS_CODE,HttpStatus.OK.value());
            response.put(Keys.MESSAGE,"Greetings, I am Optimus Prime!!");

            return ResponseEntity.status(HttpStatus.OK).body(response);

        }

        @PostMapping("/signup")
        public ResponseEntity<?> signup(@RequestBody SignupRequest signupRequest){

            Map<String,Object> response = new HashMap<>();

            response.put(Keys.TIMESTAMP,System.currentTimeMillis());

            if(signupRequest!=null){

                Object signupResponse = this.authenticationService.signup(signupRequest);

                if(signupResponse instanceof String){

                    response.put(Keys.STATUS,HttpStatus.BAD_REQUEST.name());
                    response.put(Keys.STATUS_CODE,HttpStatus.BAD_REQUEST.value());
                    response.put(Keys.MESSAGE,signupResponse);

                    return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(response);

                }else{

                    response.put(Keys.STATUS,HttpStatus.OK.name());
                    response.put(Keys.STATUS_CODE,HttpStatus.OK.value());
                    response.put(Keys.DATA,signupResponse);
                    response.put(Keys.MESSAGE,"User signed up successfully");

                    return ResponseEntity.status(HttpStatus.CREATED).body(response);
                }

            }
                response.put(Keys.STATUS,HttpStatus.NOT_FOUND.name());
                response.put(Keys.STATUS_CODE,HttpStatus.NOT_FOUND.value());
                response.put(Keys.MESSAGE,"Signup request is null");
                return ResponseEntity.status(HttpStatus.NOT_FOUND).body(response);

        }

        @PostMapping("/login")
        public ResponseEntity<?> login(@RequestBody LoginRequest loginRequest){

            Map<String,Object> response = new HashMap<>();

            response.put(Keys.TIMESTAMP,System.currentTimeMillis());

            if(loginRequest!=null){

                Object loginResponse = this.authenticationService.login(loginRequest);

                if(loginResponse instanceof String){

                    response.put(Keys.STATUS,HttpStatus.BAD_REQUEST.name());
                    response.put(Keys.STATUS_CODE,HttpStatus.BAD_REQUEST.value());
                    response.put(Keys.MESSAGE,loginResponse);

                    return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(response);

                }else{

                    response.put(Keys.STATUS,HttpStatus.OK.name());
                    response.put(Keys.STATUS_CODE,HttpStatus.OK.value());
                    response.put(Keys.DATA,loginResponse);
                    response.put(Keys.MESSAGE,"User login successfully");

                    return ResponseEntity.status(HttpStatus.OK).body(response);
                }

            }
            response.put(Keys.STATUS,HttpStatus.NOT_FOUND.name());
            response.put(Keys.STATUS_CODE,HttpStatus.NOT_FOUND.value());
            response.put(Keys.MESSAGE,"Login request is null");
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(response);

        }

        @GetMapping("/user/me")
        public ResponseEntity<?> getCurrentUser(@AuthenticationPrincipal UserPrinciple userPrinciple) {

            Map<String,Object> response = new HashMap<>();

            response.put(Keys.TIMESTAMP,System.currentTimeMillis());

            if(userPrinciple!=null && userPrinciple.users!=null){

                response.put(Keys.STATUS,HttpStatus.OK.name());
                response.put(Keys.STATUS_CODE,HttpStatus.OK.value());

                LoginResponse loginResponse = LoginResponse.builder()
                .users(userPrinciple.users)
                .jwtToken(this.jwtService.getJwtToken(userPrinciple.users))
                .build();
                response.put(Keys.DATA,loginResponse);
                response.put(Keys.MESSAGE,"Welcome "+userPrinciple.users.getUsername());
                return ResponseEntity.status(HttpStatus.OK).body(response);

            }else{
                response.put(Keys.STATUS,HttpStatus.UNAUTHORIZED.name());
                response.put(Keys.STATUS_CODE,HttpStatus.UNAUTHORIZED.value());
                response.put(Keys.MESSAGE,"Authorization failed");
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(response);
            }

        }


    }

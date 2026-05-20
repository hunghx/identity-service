package ra.identiyservice.controller;

import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.web.bind.annotation.*;
import ra.identiyservice.dto.request.AuthRequest;
import ra.identiyservice.dto.request.LogoutRequest;
import ra.identiyservice.dto.request.RefreshTokenRequest;
import ra.identiyservice.dto.response.AuthResponse;
import ra.identiyservice.dto.response.JwtResponse;
import ra.identiyservice.service.AuthService;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    @PostMapping("/register")
    public ResponseEntity<String> register(@RequestBody AuthRequest request) {
        return ResponseEntity.ok(authService.register(request));
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody AuthRequest request) {
            JwtResponse response = authService.login(request);
            return ResponseEntity.ok(response);
    }
    @PostMapping("/refresh")
    public ResponseEntity<JwtResponse> handleRefreshToken(@RequestBody RefreshTokenRequest request){
        return ResponseEntity.ok(authService.refreshToken(request));
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletRequest request , @RequestBody LogoutRequest logoutRequest){
        authService.logout(request, logoutRequest);
        return ResponseEntity.noContent().build();
    }

}
package ra.identiyservice.service;

import io.jsonwebtoken.JwtException;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import ra.identiyservice.config.JwtUtil;
import ra.identiyservice.dto.request.AuthRequest;
import ra.identiyservice.dto.request.RefreshTokenRequest;
import ra.identiyservice.dto.response.AuthResponse;
import ra.identiyservice.dto.response.JwtResponse;
import ra.identiyservice.entity.RefreshToken;
import ra.identiyservice.entity.Role;
import ra.identiyservice.entity.User;
import ra.identiyservice.repository.RefreshTokenRepository;
import ra.identiyservice.repository.UserRepository;

import java.util.Date;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtUtil jwtUtil;

    // Đăng ký (Không thay đổi)
    public String register(AuthRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new RuntimeException("Tên đăng nhập đã tồn tại!");
        }

        User newUser = new User();
        newUser.setUsername(request.getUsername());
        newUser.setPassword(passwordEncoder.encode(request.getPassword()));
        newUser.setRole(Role.ROLE_USER); // Mặc định là USER

        userRepository.save(newUser);
        return "Đăng ký thành công!";
    }

    // Đăng nhập (Thay đổi logic sinh token)
    public JwtResponse login(AuthRequest request) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getUsername(),
                        request.getPassword()
                )
        );

        // Lấy Role từ đối tượng Authentication (được CustomUserDetailsService nạp vào)
        String role = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .findFirst()
                .orElse("ROLE_USER"); // Fallback an toàn

        // Sinh token có chứa Username và Role
        User u = userRepository.findByUsername(request.getUsername()).get();
        String accessToken = jwtUtil.generateToken(request.getUsername(), role);
        String refreshToken = jwtUtil.generateRefreshToken(request.getUsername(), role);
        JwtResponse res = JwtResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .build();
        RefreshToken rfNew = new RefreshToken(null, refreshToken,u,res.getExpiredRefreshTokenAt(),false);
        refreshTokenRepository.save(rfNew);
        return  res;
    }

    public JwtResponse refreshToken(RefreshTokenRequest dto){
        // B1 : lấy ra RefreshToken ở DB để kiểm tra (redis)
        RefreshToken rf = refreshTokenRepository.findByRefreshTokenHash(dto.getRefreshToken())
                .orElseThrow(() -> new JwtException("token ko tồn tại")); // trả về 401
        int compare = rf.getExpiredAt().compareTo(new Date());
        if (compare <= 0){
            throw new JwtException("Token hêt hạn truy cập"); // 401
        }
        if (rf.getIsRevoked()){
            // thu hồi toàn bộ token của user đó
            throw new JwtException("token đã bị thu hồi");
        }
        // cấp token mới
        User user = rf.getUser();
        String accessToken = jwtUtil.generateToken(user.getUsername(), user.getRole().name());
        String refreshToken = jwtUtil.generateRefreshToken(user.getUsername(), user.getRole().name());
        JwtResponse res = JwtResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .build();
        // thu hồi token cũ và lưu lại
        rf.setIsRevoked(true);
        refreshTokenRepository.save(rf);
        RefreshToken rfNew = new RefreshToken(null, refreshToken,user,res.getExpiredRefreshTokenAt(),false);
        refreshTokenRepository.save(rfNew);
        return  res;
    }
}
package ra.identiyservice.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import ra.identiyservice.config.JwtUtil;
import ra.identiyservice.dto.request.AuthRequest;
import ra.identiyservice.dto.request.LogoutRequest;
import ra.identiyservice.dto.request.RefreshTokenRequest;
import ra.identiyservice.dto.response.AuthResponse;
import ra.identiyservice.dto.response.JwtResponse;
import ra.identiyservice.entity.RefreshToken;
import ra.identiyservice.entity.Role;
import ra.identiyservice.entity.User;
import ra.identiyservice.repository.RefreshTokenRepository;
import ra.identiyservice.repository.UserRepository;

import java.util.Date;
import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtUtil jwtUtil;

    private final StringRedisTemplate redisTemplate;

    @Value("${jwt.expired}")
    private long expiredTime;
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
        // 1. Xác thực Username & Password
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getUsername(),
                        request.getPassword()
                )
        );

        String username = authentication.getName();
        String role = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .findFirst()
                .orElse("ROLE_USER");

        // 2. Sinh Token (Bên trong JwtUtil đã tự động tạo và gắn JTI)
        String token = jwtUtil.generateToken(username, role);

        // 3. Trích xuất JTI từ Token vừa tạo ra (Hoặc Thầy có thể sửa JwtUtil trả về cả Token + JTI cho tiện)
        String jti = jwtUtil.extractClaim(token, Claims::getId);

        // 4. Lưu phiên đăng nhập vào Redis (Hỗ trợ đa thiết bị)
        // Key có định dạng: session:admin:123e4567-e89b-12d3-a456-426614174000
        String redisKey = "session:" + username + ":" + jti;

        // Value có thể là User-Agent gửi từ request để biết là thiết bị nào, ở đây em gán tạm là "active"
        redisTemplate.opsForValue().set(redisKey, "active", expiredTime, TimeUnit.MILLISECONDS);
        // Sinh token có chứa Username và Role
        User u = userRepository.findByUsername(request.getUsername()).get();
        String refreshToken = jwtUtil.generateRefreshToken(request.getUsername());
        JwtResponse res = JwtResponse.builder()
                .accessToken(token)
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
        String refreshToken = jwtUtil.generateRefreshToken(user.getUsername());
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

    public void logout(HttpServletRequest request, LogoutRequest logoutRequest){
        String authHeader = request.getHeader("Authorization");

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            throw new JwtException("Token ko phải Bearer token");
        }

        String accessToken = authHeader.substring(7);

        // ==========================================
        // BƯỚC 1: XỬ LÝ ACCESS TOKEN VÀ SESSION
        // ==========================================
        try {
            Date expiration = jwtUtil.extractExpiration(accessToken);
            long ttl = expiration.getTime() - System.currentTimeMillis();

            if (ttl > 0) {
                // Đưa Access Token vào Blacklist
                redisTemplate.opsForValue().set("blacklist:" + accessToken, "logged_out", ttl, TimeUnit.MILLISECONDS);

                // Xóa phiên làm việc (Session đa thiết bị)
                String username = jwtUtil.extractUsername(accessToken);
                String jti = jwtUtil.extractJti(accessToken);
                redisTemplate.delete("session:" + username + ":" + jti);
            }
        } catch (ExpiredJwtException e) {
            // Access Token đã hết hạn thì bỏ qua, không cần đưa vào Blacklist nữa
        } catch (Exception e) {
            throw new JwtException("Access Token không hợp lệ!");
        }

        // ==========================================
        // BƯỚC 2: XỬ LÝ REFRESH TOKEN
        // ==========================================
        String refreshToken = logoutRequest.getRefreshToken();
        RefreshToken rf = refreshTokenRepository.findByRefreshTokenHash(refreshToken)
                .orElseThrow(() -> new JwtException("token ko toonf tại"));
        rf.setIsRevoked(true);
        refreshTokenRepository.save(rf);

    }
}
package ra.identiyservice.config;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@Component
public class JwtUtil {

    @Value("${jwt.secret-key}")
    private String secretKey;

    @Value("${jwt.expired}")
    private long expiredTime;

    private SecretKey getSignKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    // THAY ĐỔI: Thêm tham số role
    public String generateToken(String userName, String role) {
        Map<String, Object> claims = new HashMap<>();
        // Đưa Role vào payload của JWT để Gateway có thể đọc được
        claims.put("role", role);
        return createToken(claims, userName, expiredTime);
    }
 public String generateRefreshToken(String userName, String role) {
        Map<String, Object> claims = new HashMap<>();
        // Đưa Role vào payload của JWT để Gateway có thể đọc được
        claims.put("role", role);
        return createToken(claims, userName, expiredTime*7);
    }

    private String createToken(Map<String, Object> claims, String userName, long time) {
        return Jwts.builder()
                .claims(claims)
                .subject(userName)
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis() + time))
                .signWith(getSignKey(), Jwts.SIG.HS256)
                .compact();
    }

    // (Các hàm extractUsername, validateToken... giữ nguyên như cũ
    // vì Identity Service không còn làm nhiệm vụ Filter nữa,
    // trừ khi Thầy muốn dùng cho các API quản lý nội bộ của chính service này).
}
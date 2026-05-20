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
import java.util.UUID;
import java.util.function.Function;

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

    // THAY ĐỔI: Nhận thêm tham số jti từ bên ngoài truyền vào
    public String generateToken(String userName, String role) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("role", role);
        String jti = UUID.randomUUID().toString();
        return Jwts.builder()
                .claims(claims)
                .subject(userName)
                .id(jti) // Gắn JWT ID vào Payload
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis() + expiredTime))
                .signWith(getSignKey(), Jwts.SIG.HS256)
                .compact();
    }

    // ==========================================
    // CÁC HÀM TRÍCH XUẤT DỮ LIỆU (EXTRACT CLAIMS)
    // ==========================================

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public String extractJti(String token) {
        return extractClaim(token, Claims::getId);
    }

    public Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    // Hàm Generic để trích xuất bất kỳ trường nào
    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    // Giải mã và lấy toàn bộ Payload
    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getSignKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }
    public String generateRefreshToken(String userName) {

        // Đưa Role vào payload của JWT để Gateway có thể đọc được
        return Jwts.builder()
                .subject(userName)
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis() + expiredTime*7))
                .signWith(getSignKey(), Jwts.SIG.HS256)
                .compact();
    }

    // ==========================================
    // CÁC HÀM KIỂM TRA (VALIDATE)
    // ==========================================

    public Boolean validateToken(String token, String usernameDetails) {
        final String username = extractUsername(token);
        return (username.equals(usernameDetails) && !isTokenExpired(token));
    }

    private Boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }
}
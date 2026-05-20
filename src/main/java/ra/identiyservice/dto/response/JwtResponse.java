package ra.identiyservice.dto.response;

import lombok.Builder;
import lombok.Data;

import java.util.Date;
@Data
@Builder
public class JwtResponse {
    private String accessToken;
    private final Date expiredAccessTokenAt  = new Date(System.currentTimeMillis()+86400000);
    private String refreshToken;
    private final Date expiredRefreshTokenAt = new Date(System.currentTimeMillis()+86400000*7);
}

package ra.identiyservice.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import ra.identiyservice.entity.RefreshToken;

import java.util.List;
import java.util.Optional;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, String> {
    List<RefreshToken> findByUser_Id(Long id);
    Optional<RefreshToken> findByRefreshTokenHash(String hash);
    boolean existsByRefreshTokenHash(String hash);
}

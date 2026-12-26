package com.vikas.authservice.repository;

import com.vikas.authservice.entity.User;
import com.vikas.authservice.service.TokenStateCacheService;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface UserRepository extends JpaRepository<User, Long> {

    Optional<User> findByUsernameIgnoreCase(String username);

    Optional<User> findByEmailIgnoreCase(String email);

    Optional<User> findByUsernameIgnoreCaseOrEmailIgnoreCase(String username, String email);

    Optional<User> findByPublicId(String publicId);

    @Query("""
            SELECT new com.vikas.authservice.service.TokenStateCacheService$UserAuthState(
                u.publicId, u.enabled, u.accountLocked, u.lockedUntil, u.tokenVersion
            )
            FROM User u
            WHERE u.publicId = :publicId
            """)
    Optional<TokenStateCacheService.UserAuthState> findAuthStateByPublicId(@Param("publicId") String publicId);

    boolean existsByUsernameIgnoreCase(String username);

    boolean existsByEmailIgnoreCase(String email);
}

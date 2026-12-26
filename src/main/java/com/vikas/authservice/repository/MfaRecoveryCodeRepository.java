package com.vikas.authservice.repository;

import com.vikas.authservice.entity.MfaRecoveryCode;
import com.vikas.authservice.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface MfaRecoveryCodeRepository extends JpaRepository<MfaRecoveryCode, Long> {
    List<MfaRecoveryCode> findByUserAndUsedFalse(User user);
    void deleteByUser(User user);
}

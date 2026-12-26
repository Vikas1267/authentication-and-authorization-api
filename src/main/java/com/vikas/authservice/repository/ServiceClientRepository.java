package com.vikas.authservice.repository;

import com.vikas.authservice.entity.ServiceClient;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface ServiceClientRepository extends JpaRepository<ServiceClient, Long> {
    Optional<ServiceClient> findByClientId(String clientId);
    boolean existsByClientId(String clientId);
}

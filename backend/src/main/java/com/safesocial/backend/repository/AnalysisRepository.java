package com.safesocial.backend.repository;

import com.safesocial.backend.domain.Analysis;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AnalysisRepository extends JpaRepository<Analysis, UUID> {
    List<Analysis> findByUserIdOrderByCreatedAtDesc(UUID userId);
}

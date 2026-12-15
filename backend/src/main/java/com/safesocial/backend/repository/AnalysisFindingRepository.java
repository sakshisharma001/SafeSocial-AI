package com.safesocial.backend.repository;

import com.safesocial.backend.domain.AnalysisFinding;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AnalysisFindingRepository extends JpaRepository<AnalysisFinding, UUID> {
    List<AnalysisFinding> findByAnalysisId(UUID analysisId);
}

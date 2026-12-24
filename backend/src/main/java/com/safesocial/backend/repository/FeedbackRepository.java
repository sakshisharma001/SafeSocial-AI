package com.safesocial.backend.repository;

import com.safesocial.backend.domain.Feedback;
import com.safesocial.backend.domain.ReviewStatus;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface FeedbackRepository extends JpaRepository<Feedback, UUID> {
    List<Feedback> findByReviewStatusOrderByCreatedAtDesc(ReviewStatus reviewStatus);
    List<Feedback> findByAnalysisIdOrderByCreatedAtDesc(UUID analysisId);
}

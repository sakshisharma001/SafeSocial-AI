package com.safesocial.backend.api;

import com.safesocial.backend.domain.AuditLog;
import com.safesocial.backend.repository.AuditLogRepository;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final AuditLogRepository auditLogRepository;

    public AdminController(AuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    @GetMapping("/audit-logs/recent")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<List<AuditLogView>> recentAuditLogs() {
        List<AuditLogView> logs = auditLogRepository
                .findAll(PageRequest.of(0, 50, Sort.by(Sort.Direction.DESC, "createdAt")))
                .stream()
                .map(AuditLogView::from)
                .toList();
        return ResponseEntity.ok(logs);
    }

    public record AuditLogView(
            UUID id,
            UUID userId,
            String eventType,
            String ipAddress,
            String metadata,
            Instant createdAt
    ) {
        static AuditLogView from(AuditLog log) {
            return new AuditLogView(
                    log.getId(),
                    log.getUser() != null ? log.getUser().getId() : null,
                    log.getEventType(),
                    log.getIpAddress(),
                    log.getMetadata(),
                    log.getCreatedAt()
            );
        }
    }
}

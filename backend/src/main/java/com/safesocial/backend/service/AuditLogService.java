package com.safesocial.backend.service;

import com.safesocial.backend.domain.AuditLog;
import com.safesocial.backend.domain.User;
import com.safesocial.backend.repository.AuditLogRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditLogService {

    private final AuditLogRepository auditLogRepository;

    public AuditLogService(AuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(User user, String eventType, String ipAddress, String metadata) {
        String safeIp = ipAddress == null ? "unknown" : ipAddress.substring(0, Math.min(ipAddress.length(), 64));
        auditLogRepository.save(new AuditLog(user, eventType, safeIp, metadata));
    }
}

package com.safesocial.backend.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "analyses")
public class Analysis {

    @Id
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Enumerated(EnumType.STRING)
    @Column(name = "input_type", nullable = false, length = 32)
    private InputType inputType;

    @Column(name = "content_hash", nullable = false, length = 64)
    private String contentHash;

    @Column(name = "content_preview", nullable = false, length = 500)
    private String contentPreview;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_level", nullable = false, length = 32)
    private RiskLevel riskLevel;

    @Column(name = "risk_score", nullable = false)
    private double riskScore;

    @Column(name = "uncertainty_flag", nullable = false)
    private boolean uncertaintyFlag;

    @Column(name = "model_version", nullable = false, length = 64)
    private String modelVersion;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected Analysis() {}

    public Analysis(
            User user,
            InputType inputType,
            String contentHash,
            String contentPreview,
            RiskLevel riskLevel,
            double riskScore,
            boolean uncertaintyFlag,
            String modelVersion) {
        this.id = UUID.randomUUID();
        this.user = user;
        this.inputType = inputType;
        this.contentHash = contentHash;
        this.contentPreview = contentPreview;
        this.riskLevel = riskLevel;
        this.riskScore = riskScore;
        this.uncertaintyFlag = uncertaintyFlag;
        this.modelVersion = modelVersion;
    }

    @PrePersist
    void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID();
        }
        if (this.createdAt == null) {
            this.createdAt = Instant.now();
        }
    }

    public UUID getId() { return id; }
    public User getUser() { return user; }
    public InputType getInputType() { return inputType; }
    public String getContentHash() { return contentHash; }
    public String getContentPreview() { return contentPreview; }
    public RiskLevel getRiskLevel() { return riskLevel; }
    public double getRiskScore() { return riskScore; }
    public boolean isUncertaintyFlag() { return uncertaintyFlag; }
    public String getModelVersion() { return modelVersion; }
    public Instant getCreatedAt() { return createdAt; }
}

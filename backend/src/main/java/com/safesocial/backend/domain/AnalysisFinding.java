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
import java.util.UUID;

@Entity
@Table(name = "analysis_findings")
public class AnalysisFinding {

    @Id
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "analysis_id", nullable = false)
    private Analysis analysis;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private FindingSource source;

    @Column(nullable = false, length = 255)
    private String indicator;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private Severity severity;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String explanation;

    protected AnalysisFinding() {}

    public AnalysisFinding(
            Analysis analysis,
            FindingSource source,
            String indicator,
            Severity severity,
            String explanation) {
        this.id = UUID.randomUUID();
        this.analysis = analysis;
        this.source = source;
        this.indicator = indicator;
        this.severity = severity;
        this.explanation = explanation;
    }

    @PrePersist
    void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID();
        }
    }

    public UUID getId() { return id; }
    public Analysis getAnalysis() { return analysis; }
    public FindingSource getSource() { return source; }
    public String getIndicator() { return indicator; }
    public Severity getSeverity() { return severity; }
    public String getExplanation() { return explanation; }
}

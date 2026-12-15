CREATE TABLE users (
    id UUID PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(32) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE analyses (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    input_type VARCHAR(32) NOT NULL,
    content_hash VARCHAR(64) NOT NULL,
    content_preview VARCHAR(500) NOT NULL,
    risk_level VARCHAR(32) NOT NULL,
    risk_score DOUBLE PRECISION NOT NULL,
    uncertainty_flag BOOLEAN NOT NULL DEFAULT FALSE,
    model_version VARCHAR(64) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE analysis_findings (
    id UUID PRIMARY KEY,
    analysis_id UUID NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    source VARCHAR(32) NOT NULL,
    indicator VARCHAR(255) NOT NULL,
    severity VARCHAR(32) NOT NULL,
    explanation TEXT NOT NULL
);

CREATE TABLE feedback (
    id UUID PRIMARY KEY,
    analysis_id UUID NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label VARCHAR(32) NOT NULL,
    notes TEXT,
    review_status VARCHAR(32) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE audit_logs (
    id UUID PRIMARY KEY,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    event_type VARCHAR(64) NOT NULL,
    ip_address VARCHAR(64),
    metadata TEXT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_analyses_user_created ON analyses (user_id, created_at DESC);
CREATE INDEX idx_findings_analysis ON analysis_findings (analysis_id);
CREATE INDEX idx_feedback_review_status ON feedback (review_status);
CREATE INDEX idx_audit_logs_user_created ON audit_logs (user_id, created_at DESC);

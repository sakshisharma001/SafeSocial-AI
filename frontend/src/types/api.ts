export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'UNCERTAIN';
export type InputType = 'TEXT' | 'URL' | 'COMBINED';
export type FindingSource = 'ML' | 'RULE' | 'URL_INTEL';
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH';
export type FeedbackLabel = 'HELPFUL' | 'FALSE_POSITIVE' | 'MISSED_SCAM';
export type ReviewStatus = 'PENDING' | 'REVIEWED' | 'DISMISSED';

export interface AuthResponse {
  accessToken: string;
  tokenType: string;
  expiresInMs: number;
  userId: string;
  email: string;
  role: string;
}

export interface UserProfile {
  userId: string;
  email: string;
  role: string;
  createdAt: string;
}

export interface FindingResponse {
  source: FindingSource;
  indicator: string;
  severity: Severity;
  explanation: string;
}

export interface AnalysisSummaryResponse {
  id: string;
  inputType: InputType;
  contentPreview: string;
  riskLevel: RiskLevel;
  riskScore: number;
  uncertaintyFlag: boolean;
  createdAt: string;
}

export interface AnalysisDetailResponse {
  id: string;
  inputType: InputType;
  contentPreview: string;
  riskLevel: RiskLevel;
  riskScore: number;
  uncertaintyFlag: boolean;
  modelVersion: string;
  findings: FindingResponse[];
  recommendedActions: string[];
  createdAt: string;
}

export interface CreateAnalysisRequest {
  text?: string;
  url?: string;
}

export interface CreateFeedbackRequest {
  label: FeedbackLabel;
  notes?: string;
}

export interface FeedbackResponse {
  id: string;
  analysisId: string;
  label: FeedbackLabel;
  notes: string | null;
  reviewStatus: ReviewStatus;
  createdAt: string;
}

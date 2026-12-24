import type {
  AnalysisDetailResponse,
  AnalysisSummaryResponse,
  AuthResponse,
  CreateAnalysisRequest,
  CreateFeedbackRequest,
  FeedbackResponse,
  UserProfile,
} from '../types/api';

const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/$/, '');
const TOKEN_KEY = 'safesocial_access_token';

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers);

  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const data = (await response.json()) as { message?: string; error?: string };
      message = data.message || data.error || message;
    } catch {
      // Keep default status message
    }
    throw new ApiError(message, response.status);
  }

  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

export const api = {
  register: (email: string, password: string) =>
    request<AuthResponse>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),

  login: (email: string, password: string) =>
    request<AuthResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),

  me: () => request<UserProfile>('/api/auth/me'),

  createAnalysis: (payload: CreateAnalysisRequest) =>
    request<AnalysisDetailResponse>('/api/analyses', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getHistory: () => request<AnalysisSummaryResponse[]>('/api/analyses'),

  getAnalysisById: (id: string) =>
    request<AnalysisDetailResponse>(`/api/analyses/${encodeURIComponent(id)}`),

  submitFeedback: (analysisId: string, payload: CreateFeedbackRequest) =>
    request<FeedbackResponse>(`/api/analyses/${encodeURIComponent(analysisId)}/feedback`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getFeedback: (analysisId: string) =>
    request<FeedbackResponse[]>(`/api/analyses/${encodeURIComponent(analysisId)}/feedback`),
};

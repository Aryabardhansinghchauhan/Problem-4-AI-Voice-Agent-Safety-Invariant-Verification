import type { Role } from '../types/aegis';

export class ApiError extends Error {
  status: number;
  code: string;
  details: Record<string, unknown>;

  constructor(status: number, code: string, message: string, details: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export interface ApiAuthConfig {
  role: Role;
  actor: string;
  tenantId: string;
}

let currentAuth: ApiAuthConfig = {
  role: 'operator',
  actor: 'alex.rivera@demo.aegis.local',
  tenantId: 'demo-tenant',
};

export function setApiAuthConfig(cfg: ApiAuthConfig) {
  currentAuth = cfg;
}

export async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json');
  }
  headers.set('X-Aegis-Role', currentAuth.role);
  headers.set('X-Aegis-Actor', currentAuth.actor);
  headers.set('X-Aegis-Tenant', currentAuth.tenantId);

  const res = await fetch(`/api/v1${path}`, {
    ...init,
    headers,
  });

  const text = await res.text();
  if (!res.ok) {
    try {
      const parsed = JSON.parse(text);
      const err = parsed.error || {};
      throw new ApiError(
        res.status,
        err.code || `HTTP_${res.status}`,
        err.message || res.statusText,
        err.details || {},
      );
    } catch (e) {
      if (e instanceof ApiError) throw e;
      throw new ApiError(res.status, `HTTP_${res.status}`, text || res.statusText);
    }
  }

  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return JSON.parse(text) as T;
  }
  return text as unknown as T;
}

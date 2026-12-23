// API types and the authenticated fetch helper shared by routes, queries and pages.

export const states = [
  "enrolling",
  "pending",
  "approved",
  "quarantined",
  "revoked",
] as const;
export type Status = (typeof states)[number];
export type Role = "admin" | "user";
export type User = { username: string; role: Role };
export type Session = { token: string; expires_at: string; user: User };
export type Device = {
  id: string;
  name: string;
  state: Status;
  public_key: string | null;
  revision: number;
  owner: string | null;
  /** Overlay address, assigned on first approval. */
  address: string | null;
  /** Where peers reach the device, as its agent last reported. */
  endpoint: string | null;
  last_seen: string | null;
};
export type Member = { id: string; name: string; state: Status };
export type Group = {
  id: string;
  name: string;
  description: string;
  created_by: string;
  created_at: string;
  members: Member[];
};
export type Rule = {
  id: string;
  protocol: "tcp" | "udp" | "icmp" | "all";
  /** Canonical list such as "22,443,8000-8100"; empty means every port. */
  ports: string;
  description: string;
  created_by: string;
  created_at: string;
  source: { id: string; name: string };
  destination: { id: string; name: string };
};
/** A device returned together with a newly issued enrollment key. */
export type Issued = Device & { enrollment_key?: string; expires_at?: string };
export type Account = {
  id: string;
  username: string;
  role: Role;
  disabled: boolean;
  created_at: string;
};
/** One audit-log entry: a device decision or change, or an administrative event. */
export type Entry =
  | {
      kind: "device";
      id: string;
      name: string;
      state: Status;
      prior_state: Status | null;
      actor: string;
      occurred_at: string;
      reason: string;
    }
  | {
      kind: "admin";
      id: string;
      action: string;
      subject: string;
      detail: string;
      actor: string;
      occurred_at: string;
    };
/** Overview counts from GET /api/stats. */
export type Stats = {
  days: number;
  online_window_seconds: number;
  activity: {
    day: string;
    device_changes: number;
    access_changes: number;
    account_changes: number;
    sign_ins: number;
    failed_sign_ins: number;
  }[];
  agents: { online: number; stale: number; never: number };
};

let secret = "";
/** Use this session token for API calls; empty when signed out. */
export function setSessionToken(token: string) {
  secret = token;
}
export function hasSession() {
  return secret !== "";
}
// Set while signed in. Called when the server rejects the session mid-way.
let onUnauthorized: (() => void) | null = null;
export function setOnUnauthorized(handler: (() => void) | null) {
  onUnauthorized = handler;
}
export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}
export async function api<T>(
  path: string,
  data?: object,
  method?: "DELETE",
): Promise<T> {
  const r = await fetch("/api/" + path, {
    method: method ?? (data ? "POST" : "GET"),
    headers: {
      ...(secret ? { Authorization: "Bearer " + secret } : {}),
      ...(data ? { "Content-Type": "application/json" } : {}),
    },
    body: data ? JSON.stringify(data) : undefined,
  });
  if (!r.ok) {
    const message = (await r.text()) || "Request failed.";
    if (r.status === 401) onUnauthorized?.();
    throw new ApiError(message, r.status);
  }
  return r.status === 204 ? (undefined as T) : r.json();
}

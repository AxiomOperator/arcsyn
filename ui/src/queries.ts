// One queryOptions definition per server resource. Route loaders prefetch with
// these and pages read them with useQuery, so both share keys, fetchers and types.
import { QueryClient, queryOptions } from "@tanstack/react-query";
import {
  api,
  type Account,
  type Device,
  type Entry,
  type Group,
  type Rule,
  type Stats,
} from "./api";

export const queryClient = new QueryClient({
  defaultOptions: {
    // Data changes under the console (agents check in, other admins decide), so
    // lists poll, and opening a page always refetches: the route loader's
    // prefetch fills the cache for an instant first paint, never a stale one.
    queries: { retry: false, refetchInterval: 15_000 },
  },
});

export const devicesQuery = queryOptions({
  queryKey: ["devices"],
  queryFn: () => api<Device[]>("devices"),
});
export const myDevicesQuery = queryOptions({
  queryKey: ["my-devices"],
  queryFn: () => api<Device[]>("me/devices"),
});
export const groupsQuery = queryOptions({
  queryKey: ["groups"],
  queryFn: () => api<Group[]>("groups"),
});
export const rulesQuery = queryOptions({
  queryKey: ["rules"],
  queryFn: () => api<Rule[]>("rules"),
});
export const auditQuery = queryOptions({
  queryKey: ["audit"],
  queryFn: () => api<Entry[]>("audit"),
});
export const usersQuery = queryOptions({
  queryKey: ["users"],
  queryFn: () => api<Account[]>("users"),
});
export const statsQuery = queryOptions({
  queryKey: ["stats"],
  queryFn: () => api<Stats>("stats"),
});

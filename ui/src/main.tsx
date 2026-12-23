import {
  useState,
  useRef,
  useEffect,
  useMemo,
  createContext,
  useContext,
  type ReactNode,
} from "react";
import { createRoot } from "react-dom/client";
import {
  createRootRoute,
  createRoute,
  createRouter,
  Link,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
  useMutation,
} from "@tanstack/react-query";
import {
  flexRender,
  getCoreRowModel,
  useReactTable,
  type ColumnDef,
} from "@tanstack/react-table";
import {
  Monitor,
  History,
  LogOut,
  Plus,
  Search,
  ArrowRight,
  X,
  KeyRound,
  Clock3,
  ShieldCheck,
  ShieldAlert,
  Ban,
  Hourglass,
  Users as UsersIcon,
  Copy,
  Check,
  ScrollText,
  Network,
  Trash2,
  ClipboardList,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { ThemeProvider, useTheme } from "@/components/theme-provider";
import { ModeToggle } from "@/components/mode-toggle";
import { changelog } from "./changelog";
import "./style.css";
import logoPrimary from "./brand/Logos/arcsyn-primary.svg";
import logoReverse from "./brand/Logos/arcsyn-reverse.svg";

const states = [
  "enrolling",
  "pending",
  "approved",
  "quarantined",
  "revoked",
] as const;
type Status = (typeof states)[number];
type Role = "admin" | "user";
type User = { username: string; role: Role };
type Session = { token: string; expires_at: string; user: User };
type Device = {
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
type Member = { id: string; name: string; state: Status };
type Group = {
  id: string;
  name: string;
  description: string;
  created_by: string;
  created_at: string;
  members: Member[];
};
type Rule = {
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
type Issued = Device & { enrollment_key?: string; expires_at?: string };
type Account = {
  id: string;
  username: string;
  role: Role;
  disabled: boolean;
  created_at: string;
};
/** One audit-log entry: a device decision or change, or an administrative event. */
type Entry =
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
const actionLabels: Record<string, string> = {
  "user.created": "Account created",
  "user.disabled": "Account disabled",
  "user.enabled": "Account enabled",
  "user.password_reset": "Password reset",
  "sign_in.succeeded": "Signed in",
  "sign_in.failed": "Sign-in failed",
  "sign_in.locked": "Sign-in blocked",
  "session.signed_out": "Signed out",
  "group.created": "Group created",
  "group.deleted": "Group deleted",
  "rule.created": "Rule added",
  "rule.deleted": "Rule deleted",
};
// Brand registry state colors. Enrolling has no brand state, so it uses the neutral pair.
const colors = {
  enrolling: "bg-muted text-muted-foreground",
  pending: "bg-(--state-pending-bg) text-(--state-pending)",
  approved: "bg-(--state-approved-bg) text-(--state-approved)",
  quarantined: "bg-(--state-quarantined-bg) text-(--state-quarantined)",
  revoked: "bg-(--state-revoked-bg) text-(--state-revoked)",
};
const icons = {
  enrolling: Hourglass,
  pending: Clock3,
  approved: ShieldCheck,
  quarantined: ShieldAlert,
  revoked: Ban,
};
// Transitions the server permits from each state. Keep in step with `permitted` in src/devices.rs.
const transitions: Record<Status, Status[]> = {
  enrolling: ["revoked"],
  pending: ["approved", "revoked"],
  approved: ["quarantined", "revoked"],
  quarantined: ["approved", "revoked"],
  revoked: [],
};
const noDevices: Device[] = [];
const noAccounts: Account[] = [];
const noGroups: Group[] = [];
const noRules: Rule[] = [];
const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: false, refetchInterval: 15000 } },
});
let secret = "";
// Set while signed in. Called when the server rejects the session mid-way.
let onUnauthorized: (() => void) | null = null;
class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}
async function api<T>(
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
function generatePassword() {
  const bytes = crypto.getRandomValues(new Uint8Array(18));
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_");
}
const UserContext = createContext<User | null>(null);
function useUser() {
  const user = useContext(UserContext);
  if (!user) throw new Error("Not signed in");
  return user;
}
/** The supplied logo artwork: primary on light surfaces, reverse on navy or dark ones. */
function Logo({ surface = "page" }: { surface?: "page" | "navy" }) {
  const { resolved } = useTheme();
  const reverse = surface === "navy" || resolved === "dark";
  return (
    <img
      src={reverse ? logoReverse : logoPrimary}
      alt="ArcSyn"
      // 28 px tall keeps the full logo above its 124 px minimum width.
      className="h-7 w-auto"
      width={133}
      height={28}
    />
  );
}
function SignIn({
  onSignedIn,
  expired,
}: {
  onSignedIn: (s: Session) => void;
  expired: boolean;
}) {
  const auth = useMutation({
    mutationFn: (credentials: { username: string; password: string }) =>
      api<Session>("login", credentials),
    onSuccess: onSignedIn,
  });
  return (
    <main className="min-h-screen grid place-items-center px-5">
      <ModeToggle className="fixed top-4 right-4" />
      <form
        className="w-full max-w-sm bg-card p-8 rounded-lg border border-border shadow-sm space-y-6"
        onSubmit={(e) => {
          e.preventDefault();
          const form = new FormData(e.currentTarget);
          auth.mutate({
            username: String(form.get("username")).trim(),
            password: String(form.get("password")),
          });
        }}
      >
        <Logo />
        <div>
          <h1 className="text-2xl">Sign in</h1>
          <p className="mt-1 text-muted-foreground text-sm">
            Enroll devices, review them and decide which ones connect.
          </p>
        </div>
        <label>
          Username
          <input
            name="username"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            required
          />
        </label>
        <label>
          Password
          <input
            name="password"
            type="password"
            autoComplete="current-password"
            required
          />
        </label>
        {auth.error ? (
          <p role="alert" className="text-sm text-destructive">
            {auth.error.message}
          </p>
        ) : (
          expired && (
            <p role="alert" className="text-sm text-destructive">
              Your session ended. Sign in again.
            </p>
          )
        )}
        <Button className="w-full" disabled={auth.isPending}>
          Sign in <ArrowRight />
        </Button>
      </form>
    </main>
  );
}
function Shell() {
  const [session, setSession] = useState<Session | null>(null);
  const [expired, setExpired] = useState(false);
  useEffect(() => {
    if (!session) return;
    onUnauthorized = () => {
      onUnauthorized = null;
      secret = "";
      queryClient.clear();
      setExpired(true);
      setSession(null);
    };
    return () => {
      onUnauthorized = null;
    };
  }, [session]);
  if (!session)
    return (
      <SignIn
        expired={expired}
        onSignedIn={(s) => {
          secret = s.token;
          setExpired(false);
          setSession(s);
        }}
      />
    );
  const admin = session.user.role === "admin";
  return (
    <UserContext.Provider value={session.user}>
      <header className="navy-surface">
        <div className="mx-auto px-5 max-w-6xl flex flex-wrap items-center gap-x-10">
          <div className="my-4 py-1">
            <Logo surface="navy" />
          </div>
          <nav className="flex self-stretch max-sm:order-last max-sm:w-full min-h-12 gap-3 max-sm:gap-0 overflow-x-auto">
            <Link to="/" activeOptions={{ exact: true }}>
              <Monitor size={16} /> {admin ? "Devices" : "My devices"}
            </Link>
            {admin && (
              <>
                <Link to="/access">
                  <Network size={16} /> Access
                </Link>
                <Link to="/audit">
                  <History size={16} /> Audit log
                </Link>
                <Link to="/users">
                  <UsersIcon size={16} /> Users
                </Link>
                <Link to="/changelog">
                  <ScrollText size={16} /> Change log
                </Link>
              </>
            )}
          </nav>
          <div className="ml-auto flex gap-4 items-center">
            <span className="text-xs font-bold text-arc-frost">
              {session.user.username} · {session.user.role}
            </span>
            <ModeToggle className="text-arc-frost hover:bg-arc-steel hover:text-arc-white" />
            <Button
              variant="ghost"
              size="icon"
              aria-label="Sign out"
              className="text-arc-frost hover:bg-arc-steel hover:text-arc-white"
              onClick={async () => {
                onUnauthorized = null;
                await api("logout", {}).catch(() => undefined);
                secret = "";
                queryClient.clear();
                location.reload();
              }}
            >
              <LogOut />
            </Button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-5 py-9">
        <Outlet />
      </main>
    </UserContext.Provider>
  );
}
function Badge({ status }: { status: Status }) {
  const Icon = icons[status];
  return (
    <span
      className={
        "inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs capitalize font-bold " +
        colors[status]
      }
    >
      <Icon size={14} />
      {status}
    </span>
  );
}
function Panel({ children }: { children: ReactNode }) {
  return (
    <section className="mt-6 bg-card border border-border rounded-lg shadow-xs overflow-hidden">
      {children}
    </section>
  );
}
function Dialog({
  title,
  close,
  children,
}: {
  title: string;
  close: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog ref={ref} aria-labelledby="dialog-title" onCancel={close}>
      <div className="space-y-5">
        <div className="flex items-center justify-between">
          <h2
            id="dialog-title"
            className="font-bold text-xl tracking-tight break-all"
          >
            {title}
          </h2>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            aria-label="Close"
            onClick={close}
          >
            <X />
          </Button>
        </div>
        {children}
      </div>
    </dialog>
  );
}
function Actions({ children }: { children: ReactNode }) {
  return <div className="flex justify-end gap-3">{children}</div>;
}
function Alert({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="text-sm text-destructive">
      {children}
    </p>
  );
}
function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      onClick={async () => {
        await navigator.clipboard.writeText(text);
        setCopied(true);
      }}
    >
      {copied ? <Check /> : <Copy />}
      {copied ? "Copied" : label}
    </Button>
  );
}
function Command({ text, label }: { text: string; label: string }) {
  return (
    <div className="space-y-2">
      <pre
        aria-label={label}
        className="font-mono text-xs whitespace-pre-wrap break-all bg-(--code-bg) border border-border rounded-lg p-3"
      >
        {text}
      </pre>
      <div className="flex justify-end">
        <CopyButton text={text} label="Copy command" />
      </div>
    </div>
  );
}
/** Shows a freshly issued enrollment key once, as a ready-to-run agent command. */
function EnrollmentKey({
  issued,
  close,
}: {
  issued: Issued;
  close: () => void;
}) {
  return (
    <Dialog title={issued.name} close={close}>
      <p className="text-sm">
        Run this on the device. The key works once, expires{" "}
        <strong>{new Date(issued.expires_at!).toLocaleString()}</strong>, and is
        shown only now.
      </p>
      <Command
        label="Enrollment command"
        text={`arcsyn-agent enroll --server ${location.origin} --key ${issued.enrollment_key}`}
      />
      <p className="text-sm text-muted-foreground">
        The agent creates the device's WireGuard key pair locally and sends only
        the public key. The device then waits for your review.
      </p>
      <Actions>
        <Button type="button" onClick={close}>
          Done
        </Button>
      </Actions>
    </Dialog>
  );
}
function fieldsOf(form: HTMLFormElement) {
  return Object.fromEntries(
    [...new FormData(form)].map(([k, v]) => [k, String(v).trim()]),
  );
}
function AddDevice({ close }: { close: () => void }) {
  const [issued, setIssued] = useState<Issued | null>(null);
  const create = useMutation({
    mutationFn: (data: object) => api<Issued>("devices", data),
    onSuccess: (device) => {
      queryClient.invalidateQueries();
      if (device.enrollment_key) setIssued(device);
      else close();
    },
  });
  if (issued) return <EnrollmentKey issued={issued} close={close} />;
  return (
    <Dialog title="Add device" close={close}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          const { public_key, ...rest } = fieldsOf(e.currentTarget);
          create.mutate(public_key ? { ...rest, public_key } : rest);
        }}
      >
        <label>
          Hostname
          <input
            required
            name="name"
            maxLength={63}
            placeholder="lab-node-01"
          />
        </label>
        <label>
          WireGuard public key{" "}
          <span className="font-normal text-muted-foreground">(optional)</span>
          <input
            name="public_key"
            autoComplete="off"
            placeholder="Leave blank to issue an enrollment key"
          />
        </label>
        <p className="text-sm text-muted-foreground">
          Leave the key blank and the registry issues a single-use enrollment
          key for the agent. Never enter a private key.
        </p>
        {create.error && <Alert>{create.error.message}</Alert>}
        <Actions>
          <Button type="button" variant="outline" onClick={close}>
            Cancel
          </Button>
          <Button disabled={create.isPending}>Add device</Button>
        </Actions>
      </form>
    </Dialog>
  );
}
/** Group membership decides which access rules apply to a device. */
function Groups({
  device,
  onChanged,
}: {
  device: Device;
  onChanged: () => Promise<void>;
}) {
  const groups = useQuery({
    queryKey: ["groups"],
    queryFn: () => api<Group[]>("groups"),
    refetchOnMount: "always",
  });
  const [choice, setChoice] = useState("");
  const add = useMutation({
    mutationFn: (group: string) =>
      api("groups/" + group + "/members", { device: device.id }),
    onSuccess: async () => {
      setChoice("");
      await onChanged();
    },
  });
  const remove = useMutation({
    mutationFn: (group: string) =>
      api("groups/" + group + "/members/" + device.id, undefined, "DELETE"),
    onSuccess: onChanged,
  });
  const all = groups.data ?? noGroups;
  const mine = all.filter((g) => g.members.some((m) => m.id === device.id));
  const others = all.filter((g) => !mine.includes(g));
  const error = add.error ?? remove.error ?? groups.error;
  return (
    <fieldset className="space-y-3 rounded-lg border border-border p-3">
      <legend className="px-1 text-sm font-bold">Groups</legend>
      <p className="text-xs text-muted-foreground">
        Approval alone grants no access. Rules on the{" "}
        <Link to="/access" className="font-bold">
          Access
        </Link>{" "}
        page connect groups; this device's agent accepts only what they allow.
      </p>
      {mine.length ? (
        <ul className="space-y-2">
          {mine.map((g) => (
            <li key={g.id} className="flex items-center gap-3 text-sm">
              <span className="font-bold break-all">{g.name}</span>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                className="ml-auto"
                aria-label={"Remove from group " + g.name}
                disabled={remove.isPending}
                onClick={() => remove.mutate(g.id)}
              >
                Remove
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-muted-foreground">
          {groups.isPending ? "Loading…" : "Not in any group yet."}
        </p>
      )}
      {others.length > 0 && (
        <div className="flex gap-2">
          <select
            aria-label="Group to join"
            className="flex-1"
            value={choice}
            onChange={(e) => setChoice(e.target.value)}
          >
            <option value="">Choose a group…</option>
            {others.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-auto"
            disabled={!choice || add.isPending}
            onClick={() => add.mutate(choice)}
          >
            Add to group
          </Button>
        </div>
      )}
      {error && <Alert>{error.message}</Alert>}
    </fieldset>
  );
}
function Review({
  device: opened,
  close,
}: {
  device: Device;
  close: () => void;
}) {
  // The record under review. Replaced with fresh server state after a conflict,
  // so the administrator sees what changed before deciding again.
  const [device, setDevice] = useState(opened);
  const [notice, setNotice] = useState("");
  const [issued, setIssued] = useState<Issued | null>(null);
  const refreshAfterConflict = async (error: Error) => {
    await queryClient.invalidateQueries();
    if (!(error instanceof ApiError) || error.status !== 409) return;
    const fresh = queryClient
      .getQueryData<Device[]>(["devices"])
      ?.find((d) => d.id === device.id);
    if (fresh && fresh.revision !== device.revision) {
      setDevice(fresh);
      setNotice(
        `This device changed to ${fresh.state} (revision ${fresh.revision}) since you opened it. Nothing was saved. Review the current state and submit again.`,
      );
    }
  };
  const change = useMutation({
    mutationFn: (data: object) =>
      api("devices/" + device.id + "/decisions", data),
    onSuccess: () => {
      queryClient.invalidateQueries();
      close();
    },
    onError: refreshAfterConflict,
  });
  const reissue = useMutation({
    mutationFn: () =>
      api<Issued>("devices/" + device.id + "/enrollment-key", {}),
    onSuccess: (fresh) => {
      queryClient.invalidateQueries();
      setIssued(fresh);
    },
    onError: refreshAfterConflict,
  });
  // Group changes give the device a new revision; pick it up so decisions still apply.
  const reload = async () => {
    await queryClient.invalidateQueries();
    const fresh = queryClient
      .getQueryData<Device[]>(["devices"])
      ?.find((d) => d.id === device.id);
    if (fresh) setDevice(fresh);
  };
  if (issued) return <EnrollmentKey issued={issued} close={close} />;
  const options = transitions[device.state];
  const error = notice || change.error?.message || reissue.error?.message;
  return (
    <Dialog title={device.name} close={close}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          setNotice("");
          change.mutate({
            ...fieldsOf(e.currentTarget),
            revision: device.revision,
          });
        }}
      >
        <div>
          <Badge status={device.state} />
          {device.public_key ? (
            <p className="mt-3 font-mono text-xs break-all">
              {device.public_key}
            </p>
          ) : (
            <p className="mt-3 text-sm text-muted-foreground">
              No public key yet. Waiting for the agent to enroll.
            </p>
          )}
          {device.owner && (
            <p className="mt-2 text-xs text-muted-foreground">
              Enrolled from the agent by {device.owner}
            </p>
          )}
          {device.public_key && (
            <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
              <dt className="text-muted-foreground">Address</dt>
              <dd className="font-mono">
                {device.address ?? "Assigned on first approval"}
              </dd>
              <dt className="text-muted-foreground">Endpoint</dt>
              <dd className="font-mono break-all">
                {device.endpoint ?? "Not published"}
              </dd>
              <dt className="text-muted-foreground">Agent last seen</dt>
              <dd>
                {device.last_seen
                  ? new Date(device.last_seen).toLocaleString()
                  : "Never"}
              </dd>
            </dl>
          )}
        </div>
        {device.state !== "revoked" && (
          <Groups device={device} onChanged={reload} />
        )}
        {device.state === "enrolling" && (
          <div className="flex items-center justify-between gap-3 rounded-lg border border-border p-3">
            <p className="text-sm text-muted-foreground">
              Lost or expired key? Issuing a new one cancels the old one.
            </p>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={reissue.isPending}
              onClick={() => {
                setNotice("");
                reissue.mutate();
              }}
            >
              <KeyRound /> New key
            </Button>
          </div>
        )}
        {options.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            This record is revoked. No further decisions are possible.
          </p>
        ) : (
          <>
            <label>
              New status
              <select
                key={device.revision}
                className="block mt-2 w-full capitalize"
                name="state"
              >
                {options.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Reason
              <input
                required
                maxLength={240}
                name="reason"
                placeholder="Enter a review note"
              />
            </label>
            <p className="text-sm text-muted-foreground">
              Revocation is permanent for this record. Decisions only update the
              lab registry.
            </p>
          </>
        )}
        {error && <Alert>{error}</Alert>}
        <Actions>
          <Button type="button" variant="outline" onClick={close}>
            Cancel
          </Button>
          <Button disabled={change.isPending || options.length === 0}>
            Save decision
          </Button>
        </Actions>
      </form>
    </Dialog>
  );
}
function Devices() {
  const {
    data = noDevices,
    isPending,
    error,
  } = useQuery({
    queryKey: ["devices"],
    queryFn: () => api<Device[]>("devices"),
  });
  const [reviewing, setReviewing] = useState<Device | null>(null);
  const [adding, setAdding] = useState(false);
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<Status | "all">("all");
  const columns = useMemo<ColumnDef<Device>[]>(
    () => [
      {
        accessorKey: "name",
        header: "Device",
        cell: ({ row }) => (
          <span className="flex gap-2 items-center font-bold">
            <Monitor size={16} className="text-muted-foreground" />
            {row.original.name}
          </span>
        ),
      },
      {
        accessorKey: "state",
        header: "Status",
        cell: ({ row }) => <Badge status={row.original.state} />,
      },
      {
        accessorKey: "public_key",
        header: "Public key",
        cell: ({ row }) => {
          const key = row.original.public_key;
          return key ? (
            <code title={key} className="text-xs text-muted-foreground">
              {key.slice(0, 10)}…{key.slice(-7)}
            </code>
          ) : (
            <span className="text-xs text-muted-foreground">
              Awaiting enrollment
            </span>
          );
        },
      },
      {
        accessorKey: "owner",
        header: "Enrolled by",
        cell: ({ row }) => (
          <span className="text-muted-foreground">
            {row.original.owner ?? "—"}
          </span>
        ),
      },
      {
        accessorKey: "address",
        header: "Address",
        cell: ({ row }) =>
          row.original.address ? (
            <code className="text-xs">{row.original.address}</code>
          ) : (
            <span className="text-muted-foreground">—</span>
          ),
      },
      { accessorKey: "revision", header: "Revision" },
      {
        id: "actions",
        header: () => <span className="sr-only">Actions</span>,
        cell: ({ row }) =>
          row.original.state === "revoked" ? (
            <span className="text-muted-foreground text-xs">Closed</span>
          ) : (
            <Button
              size="sm"
              variant="outline"
              onClick={() => setReviewing(row.original)}
            >
              Review <ArrowRight />
            </Button>
          ),
      },
    ],
    [],
  );
  const rows = useMemo(
    () =>
      data.filter(
        (d) =>
          (filter === "all" || d.state === filter) &&
          (d.name.includes(q.toLowerCase()) ||
            (d.public_key ?? "").includes(q)),
      ),
    [data, filter, q],
  );
  const table = useReactTable({
    autoResetPageIndex: false,
    // Key rows by device, not position: the list re-sorts as devices change, and
    // index keys would let a click land on whichever device moved into that row.
    getRowId: (d) => d.id,
    data: rows,
    columns,
    getCoreRowModel: getCoreRowModel(),
  });
  return (
    <>
      <div className="flex flex-wrap justify-between items-center gap-4">
        <div>
          <h1>Devices</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Issue enrollment keys, review devices and add approved ones to
            groups that access rules connect.
          </p>
        </div>
        <Button onClick={() => setAdding(true)}>
          <Plus />
          Add device
        </Button>
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-5 mt-7 gap-3">
        {states.map((s) => {
          const Icon = icons[s];
          return (
            <button
              key={s}
              aria-pressed={filter === s}
              onClick={() => setFilter(filter === s ? "all" : s)}
              className="flex items-center gap-3 p-4 border border-border bg-card rounded-lg cursor-pointer hover:border-arc-slate aria-pressed:border-arc-rust aria-pressed:ring-1 aria-pressed:ring-arc-rust"
            >
              <span className={"p-2 rounded-lg max-lg:hidden " + colors[s]}>
                <Icon size={20} />
              </span>
              <span className="text-sm text-muted-foreground capitalize">
                {s}
              </span>
              <strong className="ml-auto text-xl">
                {isPending || error
                  ? "—"
                  : data.filter((d) => d.state === s).length}
              </strong>
            </button>
          );
        })}
      </div>
      <Panel>
        <div className="p-4 flex gap-3 items-center flex-wrap">
          <div className="relative">
            <Search
              className="absolute top-3 left-3 text-muted-foreground"
              size={16}
            />
            <input
              aria-label="Search devices"
              type="search"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              className="pl-9 w-full sm:w-72"
              placeholder="Search by name or public key"
            />
          </div>
          {filter !== "all" && (
            <Button size="sm" variant="ghost" onClick={() => setFilter("all")}>
              Clear status <X />
            </Button>
          )}
          <span className="ml-auto text-muted-foreground text-sm">
            {table.getRowModel().rows.length} of {data.length} devices
          </span>
        </div>
        {/* relative: keeps the sr-only header inside the scroll area on narrow screens. */}
        <div className="relative overflow-auto">
          <table>
            <thead>
              {table.getHeaderGroups().map((g) => (
                <tr key={g.id}>
                  {g.headers.map((h) => (
                    <th key={h.id}>
                      {flexRender(h.column.columnDef.header, h.getContext())}
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody>
              {table.getRowModel().rows.map((row) => (
                <tr key={row.id}>
                  {row.getVisibleCells().map((c) => (
                    <td key={c.id}>
                      {flexRender(c.column.columnDef.cell, c.getContext())}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {(!table.getRowModel().rows.length || error) && (
          <div className="text-center p-12 text-muted-foreground text-sm">
            <KeyRound className="mx-auto mb-3 text-muted-foreground" />
            {error?.message ??
              (isPending
                ? "Loading devices…"
                : data.length
                  ? "No matches. Try clearing your filters."
                  : "Add a device to issue its enrollment key.")}
          </div>
        )}
      </Panel>
      {adding && <AddDevice close={() => setAdding(false)} />}
      {reviewing && (
        <Review device={reviewing} close={() => setReviewing(null)} />
      )}
    </>
  );
}
/** Home page for accounts with the user role: devices they enrolled from the agent. */
function MyDevices() {
  const me = useUser();
  const {
    data = noDevices,
    error,
    isPending,
  } = useQuery({
    queryKey: ["my-devices"],
    queryFn: () => api<Device[]>("me/devices"),
  });
  return (
    <>
      <h1>My devices</h1>
      <p className="mt-1 text-muted-foreground text-sm">
        Enroll a device by running this on it. An administrator reviews every
        device before it receives access.
      </p>
      <div className="mt-4 max-w-2xl">
        <Command
          label="Agent sign-in command"
          text={`arcsyn-agent login --server ${location.origin} --username ${me.username}`}
        />
      </div>
      <Panel>
        {error && <p className="p-6">{error.message}</p>}
        {!data.length && !error && (
          <p className="p-6 text-sm text-muted-foreground">
            {isPending ? "Loading…" : "No devices enrolled yet."}
          </p>
        )}
        {data.map((d) => (
          <article
            key={d.id}
            className="p-5 border-b last:border-b-0 border-border flex flex-wrap gap-4 items-center"
          >
            <Badge status={d.state} />
            <strong className="break-all">{d.name}</strong>
            <code className="text-xs text-muted-foreground break-all">
              {d.public_key}
            </code>
          </article>
        ))}
      </Panel>
    </>
  );
}
function Home() {
  return useUser().role === "admin" ? <Devices /> : <MyDevices />;
}
function AdminOnly({ children }: { children: ReactNode }) {
  return useUser().role === "admin" ? (
    children
  ) : (
    <p>This page needs the administrator role.</p>
  );
}
function Audit() {
  const {
    data = [],
    error,
    isPending,
  } = useQuery({ queryKey: ["audit"], queryFn: () => api<Entry[]>("audit") });
  return (
    <>
      <h1>Audit log</h1>
      <p className="mt-1 text-muted-foreground text-sm">
        Latest 200 changes to devices, accounts, sign-ins, groups and rules, in
        local time.
      </p>
      <Panel>
        {error && (
          <p role="alert" className="p-6">
            {error.message}
          </p>
        )}
        {!data.length && !error && (
          <p className="p-6">
            {isPending ? "Loading…" : "Nothing recorded yet."}
          </p>
        )}
        {data.map((e) => (
          <article
            key={e.id}
            className="p-5 border-b last:border-b-0 border-border flex flex-wrap gap-4 items-start"
          >
            {e.kind === "admin" ? (
              <>
                <span className="inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-bold bg-muted text-muted-foreground">
                  <ClipboardList size={14} />
                  {actionLabels[e.action] ?? e.action}
                </span>
                <div className="min-w-0 flex-1">
                  <strong className="break-all">{e.subject}</strong>
                  {e.detail && (
                    <p className="text-sm mt-1 break-words">{e.detail}</p>
                  )}
                  <p className="text-xs text-muted-foreground mt-1">
                    {e.actor} · <code>{e.action}</code>
                  </p>
                </div>
              </>
            ) : (
              <>
                <Badge status={e.state} />
                <div className="min-w-0 flex-1">
                  <strong className="break-all">{e.name}</strong>
                  <p className="text-sm mt-1 break-words">{e.reason}</p>
                  <p className="text-xs text-muted-foreground mt-1">
                    {e.actor} · {e.prior_state ?? "new"} → {e.state}
                  </p>
                </div>
              </>
            )}
            <time className="text-muted-foreground text-xs">
              {new Date(e.occurred_at).toLocaleString()}
            </time>
          </article>
        ))}
      </Panel>
    </>
  );
}
/** How a rule's traffic reads, for example "TCP 22, 443". Keep in step with `describe` in src/access.rs. */
function traffic(rule: Pick<Rule, "protocol" | "ports">) {
  if (rule.protocol === "all") return "All traffic";
  if (rule.protocol === "icmp") return "ICMP (ping)";
  const name = rule.protocol.toUpperCase();
  return rule.ports
    ? name + " " + rule.ports.replaceAll(",", ", ")
    : name + ", every port";
}
function NewGroup() {
  const create = useMutation({
    mutationFn: (data: object) => api<Group>("groups", data),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["groups"] }),
  });
  return (
    <form
      className="p-5 border-b border-border flex flex-wrap gap-3 items-end"
      onSubmit={(e) => {
        e.preventDefault();
        const form = e.currentTarget;
        create.mutate(fieldsOf(form), { onSuccess: () => form.reset() });
      }}
    >
      <label className="w-48">
        Group name
        <input required maxLength={63} name="name" placeholder="web" />
      </label>
      <label className="flex-1 min-w-48">
        Description
        <input maxLength={240} name="description" placeholder="Optional" />
      </label>
      <Button disabled={create.isPending}>
        <Plus /> Create group
      </Button>
      {create.error && (
        <div className="w-full">
          <Alert>{create.error.message}</Alert>
        </div>
      )}
    </form>
  );
}
function NewRule({ groups }: { groups: Group[] }) {
  const [protocol, setProtocol] = useState("tcp");
  const create = useMutation({
    mutationFn: (data: object) => api<Rule>("rules", data),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["rules"] }),
  });
  const ports = protocol === "tcp" || protocol === "udp";
  if (!groups.length)
    return (
      <p className="p-5 border-b border-border text-sm text-muted-foreground">
        Create a group first. Rules connect one group to another.
      </p>
    );
  return (
    <form
      className="p-5 border-b border-border flex flex-wrap gap-3 items-end"
      onSubmit={(e) => {
        e.preventDefault();
        const form = e.currentTarget;
        create.mutate(fieldsOf(form), {
          onSuccess: () => {
            form.reset();
            setProtocol("tcp");
          },
        });
      }}
    >
      <label>
        From group
        <select required name="source_group" className="block mt-2 w-40">
          {groups.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </label>
      <label>
        To group
        <select required name="destination_group" className="block mt-2 w-40">
          {groups.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </label>
      <label>
        Protocol
        <select
          name="protocol"
          className="block mt-2 w-32"
          value={protocol}
          onChange={(e) => setProtocol(e.target.value)}
        >
          <option value="tcp">TCP</option>
          <option value="udp">UDP</option>
          <option value="icmp">ICMP</option>
          <option value="all">All</option>
        </select>
      </label>
      {ports && (
        <label className="w-44">
          Ports
          <input name="ports" placeholder="22, 443 or blank for all" />
        </label>
      )}
      <label className="flex-1 min-w-40">
        Description
        <input maxLength={240} name="description" placeholder="Optional" />
      </label>
      <Button disabled={create.isPending}>
        <Plus /> Add rule
      </Button>
      {create.error && (
        <div className="w-full">
          <Alert>{create.error.message}</Alert>
        </div>
      )}
    </form>
  );
}
function Access() {
  const groups = useQuery({
    queryKey: ["groups"],
    queryFn: () => api<Group[]>("groups"),
  });
  const rules = useQuery({
    queryKey: ["rules"],
    queryFn: () => api<Rule[]>("rules"),
  });
  const deleteGroup = useMutation({
    mutationFn: (id: string) => api("groups/" + id, undefined, "DELETE"),
    onSettled: () => queryClient.invalidateQueries(),
  });
  const deleteRule = useMutation({
    mutationFn: (id: string) => api("rules/" + id, undefined, "DELETE"),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ["rules"] }),
  });
  const allGroups = groups.data ?? noGroups;
  const allRules = rules.data ?? noRules;
  return (
    <>
      <h1>Access</h1>
      <p className="mt-1 text-sm text-muted-foreground max-w-3xl">
        A rule lets every approved device in one group open connections to every
        approved device in another, on the protocol and ports it names. Replies
        flow back automatically. Anything no rule allows is dropped by the
        receiving device's agent. Add devices to groups from their review
        dialog.
      </p>

      <h2 className="mt-8 text-lg font-bold">Rules</h2>
      <Panel>
        <NewRule groups={allGroups} />
        {(rules.error || deleteRule.error) && (
          <p role="alert" className="p-4 text-sm text-destructive">
            {(rules.error ?? deleteRule.error)?.message}
          </p>
        )}
        {allRules.length ? (
          <div className="relative overflow-auto">
            <table>
              <thead>
                <tr>
                  <th>From</th>
                  <th>To</th>
                  <th>Traffic</th>
                  <th>Description</th>
                  <th>Added by</th>
                  <th>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {allRules.map((r) => (
                  <tr key={r.id}>
                    <td className="font-bold">{r.source.name}</td>
                    <td className="font-bold">
                      <ArrowRight
                        size={14}
                        className="inline mr-2 text-muted-foreground"
                        aria-hidden
                      />
                      {r.destination.name}
                    </td>
                    <td className="font-mono text-xs whitespace-nowrap">
                      {traffic(r)}
                    </td>
                    <td className="text-muted-foreground">{r.description}</td>
                    <td className="text-muted-foreground">{r.created_by}</td>
                    <td>
                      <div className="flex justify-end">
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Delete rule ${r.source.name} to ${r.destination.name} ${traffic(r)}`}
                          disabled={deleteRule.isPending}
                          onClick={() => deleteRule.mutate(r.id)}
                        >
                          <Trash2 /> Delete
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="p-6 text-sm text-muted-foreground">
            {rules.isPending
              ? "Loading…"
              : "No rules yet, so approved devices have no peers."}
          </p>
        )}
      </Panel>

      <h2 className="mt-8 text-lg font-bold">Groups</h2>
      <Panel>
        <NewGroup />
        {(groups.error || deleteGroup.error) && (
          <p role="alert" className="p-4 text-sm text-destructive">
            {(groups.error ?? deleteGroup.error)?.message}
          </p>
        )}
        {!allGroups.length && (
          <p className="p-6 text-sm text-muted-foreground">
            {groups.isPending ? "Loading…" : "No groups yet."}
          </p>
        )}
        {allGroups.map((g) => (
          <article
            key={g.id}
            aria-label={"Group " + g.name}
            className="p-5 border-b last:border-b-0 border-border flex flex-wrap gap-4 items-start"
          >
            <div className="min-w-0 flex-1">
              <strong className="break-all">{g.name}</strong>
              {g.description && (
                <p className="text-sm mt-1 text-muted-foreground break-words">
                  {g.description}
                </p>
              )}
              <ul className="mt-3 flex flex-wrap gap-2">
                {g.members.map((m) => (
                  <li key={m.id}>
                    <span
                      className={
                        "inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-bold " +
                        colors[m.state]
                      }
                      title={m.state}
                    >
                      {m.name}
                    </span>
                  </li>
                ))}
                {!g.members.length && (
                  <li className="text-xs text-muted-foreground">No devices</li>
                )}
              </ul>
            </div>
            <Button
              size="sm"
              variant="ghost"
              aria-label={"Delete group " + g.name}
              disabled={deleteGroup.isPending}
              onClick={() => deleteGroup.mutate(g.id)}
            >
              <Trash2 /> Delete
            </Button>
          </article>
        ))}
      </Panel>
    </>
  );
}
/** Renders `code` and **bold** spans from change-log notes; links keep their text. */
function Inline({ text }: { text: string }) {
  const plain = text.replace(/\[([^\]]+)\]\([^)]*\)/g, "$1");
  return plain.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, i) =>
    part.startsWith("`") ? (
      <code key={i} className="text-xs bg-(--code-bg) rounded px-1 py-0.5">
        {part.slice(1, -1)}
      </code>
    ) : part.startsWith("**") ? (
      <strong key={i}>{part.slice(2, -2)}</strong>
    ) : (
      part
    ),
  );
}
function Changelog() {
  const versioned = changelog.filter((c) => c.version);
  const [selected, setSelected] = useState(0);
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);
  const select = (i: number, focus = false) => {
    setSelected(i);
    if (focus) tabs.current[i]?.focus();
  };
  const current = changelog[selected];
  return (
    <>
      <h1>Change log</h1>
      <p className="mt-1 text-muted-foreground text-sm">
        Each component is versioned independently as major.minor.bugfix. From
        comparison.md, as of this build.
      </p>
      {!current ? (
        <Panel>
          <p className="p-6">This build has no change log.</p>
        </Panel>
      ) : (
        <>
          <div className="mt-6 grid gap-3 grid-cols-[repeat(auto-fit,minmax(10rem,1fr))]">
            {versioned.map((c) => {
              const i = changelog.indexOf(c);
              return (
                <button
                  key={c.name}
                  type="button"
                  aria-controls="changelog-panel"
                  onClick={() => select(i)}
                  className={
                    "text-left bg-card border rounded-lg p-4 shadow-xs hover:border-arc-slate " +
                    (i === selected
                      ? "border-arc-rust ring-1 ring-arc-rust"
                      : "border-border")
                  }
                >
                  <span className="text-sm text-muted-foreground">
                    {c.name}
                  </span>
                  <p className="text-2xl font-mono">{c.version}</p>
                  <p className="mt-1 text-xs text-muted-foreground">
                    <Inline text={c.covers ?? ""} />
                  </p>
                </button>
              );
            })}
          </div>
          <div
            role="tablist"
            aria-label="Components"
            // The base line is an inset shadow, so tab underlines cover it without overflowing:
            // any vertical overflow would give this scroller a vertical scrollbar.
            className="mt-6 flex gap-1 overflow-x-auto overflow-y-hidden shadow-[inset_0_-1px_0_var(--border)]"
            onKeyDown={(e) => {
              const last = changelog.length - 1;
              const next = {
                ArrowRight: selected === last ? 0 : selected + 1,
                ArrowLeft: selected === 0 ? last : selected - 1,
                Home: 0,
                End: last,
              }[e.key];
              if (next === undefined) return;
              e.preventDefault();
              select(next, true);
            }}
          >
            {changelog.map((c, i) => (
              <button
                key={c.name}
                ref={(el) => {
                  tabs.current[i] = el;
                }}
                role="tab"
                id={"changelog-tab-" + i}
                aria-selected={i === selected}
                aria-controls="changelog-panel"
                tabIndex={i === selected ? 0 : -1}
                onClick={() => select(i)}
                className={
                  "shrink-0 whitespace-nowrap px-4 py-2.5 border-b-[3px] text-sm font-bold " +
                  (i === selected
                    ? "border-arc-rust text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground")
                }
              >
                {c.name}
                {c.version && (
                  <span className="ml-1 font-mono text-xs font-normal">
                    {" "}
                    {c.version}
                  </span>
                )}
              </button>
            ))}
          </div>
          <section
            role="tabpanel"
            id="changelog-panel"
            aria-labelledby={"changelog-tab-" + selected}
            className="mt-4 bg-card border border-border rounded-lg shadow-xs overflow-hidden"
          >
            <h2 className="px-5 py-4 border-b border-border text-lg font-bold flex items-baseline gap-3">
              {current.name}
              {current.version && (
                <span className="text-sm font-mono text-muted-foreground">
                  {current.version}
                </span>
              )}
            </h2>
            {current.releases.length === 0 && (
              <p className="p-5 text-sm text-muted-foreground">
                No entries yet.
              </p>
            )}
            {current.releases.map((r, i) => (
              <article
                key={i}
                className="p-5 border-b last:border-b-0 border-border flex flex-wrap gap-x-5 gap-y-2"
              >
                <div className="w-36 max-sm:w-full shrink-0 space-y-1">
                  {r.version && <p className="font-mono">{r.version}</p>}
                  {r.breaking && (
                    <span className="inline-block rounded-full px-2.5 py-0.5 text-xs font-bold bg-(--state-revoked-bg) text-(--state-revoked)">
                      Breaking
                    </span>
                  )}
                  <p className="text-xs text-muted-foreground">
                    {r.date && <time dateTime={r.date}>{r.date}</time>}
                    {r.date && r.commit && " · "}
                    {r.commit && <code>{r.commit}</code>}
                  </p>
                </div>
                <p className="min-w-0 flex-1 text-sm break-words">
                  <Inline text={r.notes} />
                </p>
              </article>
            ))}
          </section>
        </>
      )}
    </>
  );
}
function PasswordField({ label }: { label: string }) {
  const [value, setValue] = useState("");
  return (
    <label>
      {label}
      <div className="flex gap-2 mt-1.5">
        <input
          required
          name="password"
          minLength={12}
          maxLength={128}
          autoComplete="new-password"
          spellCheck={false}
          className="flex-1 font-mono"
          value={value}
          onChange={(e) => setValue(e.target.value)}
        />
        <Button
          type="button"
          variant="outline"
          onClick={() => setValue(generatePassword())}
        >
          Generate
        </Button>
      </div>
      <span className="block mt-1 text-xs font-normal text-muted-foreground">
        12 to 128 characters. Share it with the user over a private channel.
      </span>
    </label>
  );
}
function AddUser({ close }: { close: () => void }) {
  const create = useMutation({
    mutationFn: (data: object) => api<Account>("users", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["users"] });
      close();
    },
  });
  return (
    <Dialog title="Add user" close={close}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          const form = new FormData(e.currentTarget);
          create.mutate({
            username: String(form.get("username")).trim().toLowerCase(),
            password: String(form.get("password")),
            role: String(form.get("role")),
          });
        }}
      >
        <label>
          Username
          <input
            required
            name="username"
            minLength={3}
            maxLength={32}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            placeholder="j.doe"
          />
        </label>
        <PasswordField label="Password" />
        <label>
          Role
          <select name="role" className="block mt-2 w-full">
            <option value="user">User: enrolls devices from the agent</option>
            <option value="admin">Administrator: full access</option>
          </select>
        </label>
        {create.error && <Alert>{create.error.message}</Alert>}
        <Actions>
          <Button type="button" variant="outline" onClick={close}>
            Cancel
          </Button>
          <Button disabled={create.isPending}>Add user</Button>
        </Actions>
      </form>
    </Dialog>
  );
}
function ResetPassword({
  account,
  close,
}: {
  account: Account;
  close: () => void;
}) {
  const reset = useMutation({
    mutationFn: (password: string) =>
      api<Account>("users/" + account.id, { password }),
    onSuccess: close,
  });
  return (
    <Dialog title={"Reset password for " + account.username} close={close}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          reset.mutate(String(new FormData(e.currentTarget).get("password")));
        }}
      >
        <PasswordField label="New password" />
        <p className="text-sm text-muted-foreground">
          This signs the user out everywhere.
        </p>
        {reset.error && <Alert>{reset.error.message}</Alert>}
        <Actions>
          <Button type="button" variant="outline" onClick={close}>
            Cancel
          </Button>
          <Button disabled={reset.isPending}>Reset password</Button>
        </Actions>
      </form>
    </Dialog>
  );
}
function Users() {
  const me = useUser();
  const {
    data = noAccounts,
    error,
    isPending,
  } = useQuery({ queryKey: ["users"], queryFn: () => api<Account[]>("users") });
  const [adding, setAdding] = useState(false);
  const [resetting, setResetting] = useState<Account | null>(null);
  const toggle = useMutation({
    mutationFn: (a: Account) => api("users/" + a.id, { disabled: !a.disabled }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ["users"] }),
  });
  return (
    <>
      <div className="flex flex-wrap justify-between items-center gap-4">
        <div>
          <h1>Users</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Accounts sign in to this console and to the agent with a username
            and password.
          </p>
        </div>
        <Button onClick={() => setAdding(true)}>
          <Plus />
          Add user
        </Button>
      </div>
      <Panel>
        {(error || toggle.error) && (
          <p role="alert" className="p-4 text-sm text-destructive">
            {(error ?? toggle.error)?.message}
          </p>
        )}
        {isPending && <p className="p-6">Loading…</p>}
        <div className="relative overflow-auto">
          <table>
            <thead>
              <tr>
                <th>Username</th>
                <th>Role</th>
                <th>Status</th>
                <th>Created</th>
                <th>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {data.map((a) => (
                <tr key={a.id}>
                  <td className="font-bold">{a.username}</td>
                  <td className="capitalize">{a.role}</td>
                  <td>
                    {a.disabled ? (
                      <span className="rounded-full px-2.5 py-0.5 text-xs font-bold bg-(--state-revoked-bg) text-(--state-revoked)">
                        Disabled
                      </span>
                    ) : (
                      <span className="rounded-full px-2.5 py-0.5 text-xs font-bold bg-(--state-approved-bg) text-(--state-approved)">
                        Active
                      </span>
                    )}
                  </td>
                  <td className="text-muted-foreground">
                    {new Date(a.created_at).toLocaleDateString()}
                  </td>
                  <td>
                    <div className="flex justify-end gap-2">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => setResetting(a)}
                      >
                        Reset password
                      </Button>
                      {a.username !== me.username && (
                        <Button
                          size="sm"
                          variant={a.disabled ? "outline" : "ghost"}
                          disabled={toggle.isPending}
                          onClick={() => toggle.mutate(a)}
                        >
                          {a.disabled ? "Enable" : "Disable"}
                        </Button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
      {adding && <AddUser close={() => setAdding(false)} />}
      {resetting && (
        <ResetPassword account={resetting} close={() => setResetting(null)} />
      )}
    </>
  );
}
const root = createRootRoute({ component: Shell });
const router = createRouter({
  routeTree: root.addChildren([
    createRoute({ getParentRoute: () => root, path: "/", component: Home }),
    createRoute({
      getParentRoute: () => root,
      path: "/access",
      component: () => (
        <AdminOnly>
          <Access />
        </AdminOnly>
      ),
    }),
    createRoute({
      getParentRoute: () => root,
      path: "/audit",
      component: () => (
        <AdminOnly>
          <Audit />
        </AdminOnly>
      ),
    }),
    createRoute({
      getParentRoute: () => root,
      path: "/users",
      component: () => (
        <AdminOnly>
          <Users />
        </AdminOnly>
      ),
    }),
    createRoute({
      getParentRoute: () => root,
      path: "/changelog",
      component: () => (
        <AdminOnly>
          <Changelog />
        </AdminOnly>
      ),
    }),
  ]),
});
createRoot(document.getElementById("root")!).render(
  <ThemeProvider defaultTheme="dark">
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  </ThemeProvider>,
);

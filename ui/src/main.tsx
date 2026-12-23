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
  Network,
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
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { changelog } from "./changelog";
import "./style.css";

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
type PeerSummary = { id: string; name: string; state: Status };
/** A device returned together with a newly issued enrollment key. */
type Issued = Device & { enrollment_key?: string; expires_at?: string };
type Account = {
  id: string;
  username: string;
  role: Role;
  disabled: boolean;
  created_at: string;
};
type Entry = {
  id: string;
  name: string;
  state: Status;
  prior_state: Status | null;
  actor: string;
  occurred_at: string;
  reason: string;
};
const colors = {
  enrolling: "bg-sky-50 text-sky-800",
  pending: "bg-amber-50 text-amber-800",
  approved: "bg-teal-50 text-teal-800",
  quarantined: "bg-violet-50 text-violet-800",
  revoked: "bg-rose-50 text-rose-800",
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
function Logo() {
  return (
    <div className="flex gap-2.5 items-center font-bold text-lg tracking-tight">
      <span className="p-2 bg-teal-800 rounded-xl text-white">
        <Network size={20} />
      </span>
      ArcSyn
    </div>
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
    <main className="min-h-screen grid place-items-center bg-slate-100 px-5">
      <form
        className="w-full max-w-sm bg-white p-8 rounded-2xl border border-slate-200 shadow-sm space-y-6"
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
          <p className="mt-1 text-slate-500 text-sm">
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
          <p role="alert" className="text-sm text-rose-700">
            {auth.error.message}
          </p>
        ) : (
          expired && (
            <p role="alert" className="text-sm text-rose-700">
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
      <header className="bg-white border-b border-slate-200">
        <div className="mx-auto px-5 max-w-6xl flex flex-wrap items-center gap-x-10">
          <div className="my-4">
            <Logo />
          </div>
          <nav className="flex self-stretch max-sm:order-last max-sm:w-full min-h-12 gap-3 max-sm:gap-0 overflow-x-auto">
            <Link to="/" activeOptions={{ exact: true }}>
              <Monitor size={16} /> {admin ? "Devices" : "My devices"}
            </Link>
            {admin && (
              <>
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
            <span className="text-xs font-medium text-slate-500">
              {session.user.username} · {session.user.role}
            </span>
            <Button
              variant="ghost"
              size="icon"
              aria-label="Sign out"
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
        "inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs capitalize font-semibold " +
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
    <section className="mt-6 bg-white border border-slate-200 rounded-xl shadow-xs overflow-hidden">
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
            className="font-semibold text-xl tracking-tight break-all"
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
    <p role="alert" className="text-sm text-rose-700">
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
        className="font-mono text-xs whitespace-pre-wrap break-all bg-slate-50 border border-slate-200 rounded-lg p-3"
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
      <p className="text-sm text-slate-500">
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
          <span className="font-normal text-slate-500">(optional)</span>
          <input
            name="public_key"
            autoComplete="off"
            placeholder="Leave blank to issue an enrollment key"
          />
        </label>
        <p className="text-sm text-slate-500">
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
/** Peerings are the access grant: an approved device reaches only its approved peers. */
function Peers({
  device,
  onChanged,
}: {
  device: Device;
  onChanged: () => Promise<void>;
}) {
  const peers = useQuery({
    queryKey: ["peers", device.id],
    queryFn: () => api<PeerSummary[]>("devices/" + device.id + "/peers"),
  });
  // Always fetch when the dialog opens, so devices enrolled since the list loaded can be chosen.
  const { data: devices = noDevices } = useQuery({
    queryKey: ["devices"],
    queryFn: () => api<Device[]>("devices"),
    refetchOnMount: "always",
  });
  const [choice, setChoice] = useState("");
  const add = useMutation({
    mutationFn: (peer: string) =>
      api("devices/" + device.id + "/peers", { peer }),
    onSuccess: async () => {
      setChoice("");
      await onChanged();
    },
  });
  const remove = useMutation({
    mutationFn: (peer: string) =>
      api("devices/" + device.id + "/peers/" + peer, undefined, "DELETE"),
    onSuccess: onChanged,
  });
  const linked = new Set((peers.data ?? []).map((p) => p.id));
  const candidates = devices.filter(
    (d) => d.id !== device.id && d.state !== "revoked" && !linked.has(d.id),
  );
  const error = add.error ?? remove.error ?? peers.error;
  return (
    <fieldset className="space-y-3 rounded-lg border border-slate-200 p-3">
      <legend className="px-1 text-sm font-semibold">Peers</legend>
      <p className="text-xs text-slate-500">
        Approval alone grants no access. While both are approved, this device
        and its peers receive each other's tunnel configuration.
      </p>
      {peers.data?.length ? (
        <ul className="space-y-2">
          {peers.data.map((p) => (
            <li key={p.id} className="flex items-center gap-3 text-sm">
              <span className="font-semibold break-all">{p.name}</span>
              <Badge status={p.state} />
              <Button
                type="button"
                size="sm"
                variant="ghost"
                className="ml-auto"
                aria-label={"Remove peer " + p.name}
                disabled={remove.isPending}
                onClick={() => remove.mutate(p.id)}
              >
                Remove
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-slate-500">
          {peers.isPending ? "Loading…" : "No peers yet."}
        </p>
      )}
      {candidates.length > 0 && (
        <div className="flex gap-2">
          <select
            aria-label="Device to peer with"
            className="flex-1"
            value={choice}
            onChange={(e) => setChoice(e.target.value)}
          >
            <option value="">Choose a device…</option>
            {candidates.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name} ({d.state})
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
            Add peer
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
  // Peering changes give both devices a new revision; pick it up so decisions still apply.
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
            <p className="mt-3 text-sm text-slate-500">
              No public key yet. Waiting for the agent to enroll.
            </p>
          )}
          {device.owner && (
            <p className="mt-2 text-xs text-slate-500">
              Enrolled from the agent by {device.owner}
            </p>
          )}
          {device.public_key && (
            <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
              <dt className="text-slate-500">Address</dt>
              <dd className="font-mono">
                {device.address ?? "Assigned on first approval"}
              </dd>
              <dt className="text-slate-500">Endpoint</dt>
              <dd className="font-mono break-all">
                {device.endpoint ?? "Not published"}
              </dd>
              <dt className="text-slate-500">Agent last seen</dt>
              <dd>
                {device.last_seen
                  ? new Date(device.last_seen).toLocaleString()
                  : "Never"}
              </dd>
            </dl>
          )}
        </div>
        {device.state !== "revoked" && (
          <Peers device={device} onChanged={reload} />
        )}
        {device.state === "enrolling" && (
          <div className="flex items-center justify-between gap-3 rounded-lg border border-slate-200 p-3">
            <p className="text-sm text-slate-600">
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
          <p className="text-sm text-slate-500">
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
            <p className="text-sm text-slate-500">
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
          <span className="flex gap-2 items-center font-semibold">
            <Monitor size={16} className="text-slate-400" />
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
            <code title={key} className="text-xs text-slate-500">
              {key.slice(0, 10)}…{key.slice(-7)}
            </code>
          ) : (
            <span className="text-xs text-slate-400">Awaiting enrollment</span>
          );
        },
      },
      {
        accessorKey: "owner",
        header: "Enrolled by",
        cell: ({ row }) => (
          <span className="text-slate-500">{row.original.owner ?? "—"}</span>
        ),
      },
      {
        accessorKey: "address",
        header: "Address",
        cell: ({ row }) =>
          row.original.address ? (
            <code className="text-xs">{row.original.address}</code>
          ) : (
            <span className="text-slate-400">—</span>
          ),
      },
      { accessorKey: "revision", header: "Revision" },
      {
        id: "actions",
        header: () => <span className="sr-only">Actions</span>,
        cell: ({ row }) =>
          row.original.state === "revoked" ? (
            <span className="text-slate-400 text-xs">Closed</span>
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
          <p className="mt-1 text-sm text-slate-500">
            Issue enrollment keys, review devices and peer approved ones to give
            them a tunnel.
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
              className="flex items-center gap-3 p-4 border border-slate-200 bg-white rounded-xl cursor-pointer hover:border-teal-600 aria-pressed:border-teal-700 aria-pressed:ring-1 aria-pressed:ring-teal-700"
            >
              <span className={"p-2 rounded-lg max-lg:hidden " + colors[s]}>
                <Icon size={20} />
              </span>
              <span className="text-sm text-slate-600 capitalize">{s}</span>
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
              className="absolute top-3 left-3 text-slate-400"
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
          <span className="ml-auto text-slate-500 text-sm">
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
          <div className="text-center p-12 text-slate-500 text-sm">
            <KeyRound className="mx-auto mb-3 text-slate-400" />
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
      <p className="mt-1 text-slate-500 text-sm">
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
          <p className="p-6 text-sm text-slate-500">
            {isPending ? "Loading…" : "No devices enrolled yet."}
          </p>
        )}
        {data.map((d) => (
          <article
            key={d.id}
            className="p-5 border-b last:border-b-0 border-slate-100 flex flex-wrap gap-4 items-center"
          >
            <Badge status={d.state} />
            <strong className="break-all">{d.name}</strong>
            <code className="text-xs text-slate-500 break-all">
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
      <p className="mt-1 text-slate-500 text-sm">
        Latest 200 registry changes in local time.
      </p>
      <Panel>
        {error && (
          <p role="alert" className="p-6">
            {error.message}
          </p>
        )}
        {!data.length && !error && (
          <p className="p-6">
            {isPending ? "Loading…" : "No decisions recorded yet."}
          </p>
        )}
        {data.map((e) => (
          <article
            key={e.id}
            className="p-5 border-b last:border-b-0 border-slate-100 flex flex-wrap gap-4 items-start"
          >
            <Badge status={e.state} />
            <div className="min-w-0 flex-1">
              <strong className="break-all">{e.name}</strong>
              <p className="text-sm mt-1 break-words">{e.reason}</p>
              <p className="text-xs text-slate-500 mt-1">
                {e.actor} · {e.prior_state ?? "new"} → {e.state}
              </p>
            </div>
            <time className="text-slate-500 text-xs">
              {new Date(e.occurred_at).toLocaleString()}
            </time>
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
      <code key={i} className="text-xs bg-slate-100 rounded px-1 py-0.5">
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
      <p className="mt-1 text-slate-500 text-sm">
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
                    "text-left bg-white border rounded-xl p-4 shadow-xs hover:border-teal-700 " +
                    (i === selected
                      ? "border-teal-700 ring-1 ring-teal-700"
                      : "border-slate-200")
                  }
                >
                  <span className="text-sm text-slate-500">{c.name}</span>
                  <p className="text-2xl font-bold font-mono">{c.version}</p>
                  <p className="mt-1 text-xs text-slate-500">
                    <Inline text={c.covers ?? ""} />
                  </p>
                </button>
              );
            })}
          </div>
          <div
            role="tablist"
            aria-label="Components"
            className="mt-6 flex gap-1 overflow-x-auto border-b border-slate-200"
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
                  "shrink-0 whitespace-nowrap px-4 py-2.5 -mb-px border-b-[3px] text-sm font-semibold " +
                  (i === selected
                    ? "border-teal-700 text-teal-800"
                    : "border-transparent text-slate-500 hover:text-slate-800")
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
            className="mt-4 bg-white border border-slate-200 rounded-xl shadow-xs overflow-hidden"
          >
            <h2 className="px-5 py-4 border-b border-slate-100 text-lg font-semibold flex items-baseline gap-3">
              {current.name}
              {current.version && (
                <span className="text-sm font-mono text-slate-500">
                  {current.version}
                </span>
              )}
            </h2>
            {current.releases.length === 0 && (
              <p className="p-5 text-sm text-slate-500">No entries yet.</p>
            )}
            {current.releases.map((r, i) => (
              <article
                key={i}
                className="p-5 border-b last:border-b-0 border-slate-100 flex flex-wrap gap-x-5 gap-y-2"
              >
                <div className="w-36 max-sm:w-full shrink-0 space-y-1">
                  {r.version && (
                    <p className="font-mono font-semibold">{r.version}</p>
                  )}
                  {r.breaking && (
                    <span className="inline-block rounded-full px-2.5 py-0.5 text-xs font-semibold bg-rose-100 text-rose-800">
                      Breaking
                    </span>
                  )}
                  <p className="text-xs text-slate-500">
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
      <span className="block mt-1 text-xs font-normal text-slate-500">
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
        <p className="text-sm text-slate-500">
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
          <p className="mt-1 text-sm text-slate-500">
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
          <p role="alert" className="p-4 text-sm text-rose-700">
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
                  <td className="font-semibold">{a.username}</td>
                  <td className="capitalize">{a.role}</td>
                  <td>
                    {a.disabled ? (
                      <span className="text-rose-700">Disabled</span>
                    ) : (
                      <span className="text-teal-800">Active</span>
                    )}
                  </td>
                  <td className="text-slate-500">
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
  <QueryClientProvider client={queryClient}>
    <RouterProvider router={router} />
  </QueryClientProvider>,
);

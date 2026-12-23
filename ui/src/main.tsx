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
  createRootRouteWithContext,
  createRoute,
  createRouter,
  lazyRouteComponent,
  Link,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import {
  QueryClientProvider,
  useQuery,
  useMutation,
  type QueryClient,
} from "@tanstack/react-query";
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
  LayoutDashboard,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { ThemeProvider, useTheme } from "@/components/theme-provider";
import { ModeToggle } from "@/components/mode-toggle";
import { changelog } from "./changelog";
import {
  api,
  ApiError,
  hasSession,
  setOnUnauthorized,
  setSessionToken,
  states,
  type Account,
  type Device,
  type Entry,
  type Group,
  type Issued,
  type Rule,
  type Session,
  type Status,
  type User,
} from "./api";
import {
  auditQuery,
  devicesQuery,
  groupsQuery,
  myDevicesQuery,
  queryClient,
  rulesQuery,
  statsQuery,
  usersQuery,
} from "./queries";
import {
  DataTable,
  columnHelper,
  sortingFromParam,
  sortingToParam,
  type Columns,
} from "./data-table";
import "./style.css";
import logoPrimary from "./brand/Logos/arcsyn-primary.svg";
import logoReverse from "./brand/Logos/arcsyn-reverse.svg";

// Charts load with the Overview page, not with the rest of the console.
const Overview = lazyRouteComponent(() => import("./overview"), "Overview");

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
const noEntries: Entry[] = [];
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
    setOnUnauthorized(() => {
      setOnUnauthorized(null);
      setSessionToken("");
      queryClient.clear();
      setExpired(true);
      setSession(null);
    });
    return () => {
      setOnUnauthorized(null);
    };
  }, [session]);
  if (!session)
    return (
      <SignIn
        expired={expired}
        onSignedIn={(s) => {
          setSessionToken(s.token);
          setExpired(false);
          setSession(s);
          // Route loaders skipped their prefetch while signed out; run them now.
          void router.invalidate();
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
                <Link to="/overview">
                  <LayoutDashboard size={16} /> Overview
                </Link>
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
                setOnUnauthorized(null);
                await api("logout", {}).catch(() => undefined);
                setSessionToken("");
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
  // Always fetch when the dialog opens, so groups created elsewhere can be chosen.
  const groups = useQuery({ ...groupsQuery, refetchOnMount: "always" });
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
          <span className="ml-3 text-xs text-muted-foreground">
            Revision {device.revision}
          </span>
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
const deviceHelper = columnHelper<Device>();
function Devices() {
  const { data = noDevices, isPending, error } = useQuery(devicesQuery);
  // Search, status filter and sort live in the URL, so a view can be bookmarked,
  // shared and restored with the back button.
  const search = homeRoute.useSearch();
  const navigate = homeRoute.useNavigate();
  const setSearch = (next: Partial<DeviceSearch>) =>
    navigate({ search: (prev) => ({ ...prev, ...next }), replace: true });
  const q = search.q ?? "";
  const filter = search.status;
  const [reviewing, setReviewing] = useState<Device | null>(null);
  const [adding, setAdding] = useState(false);
  const columns = useMemo<Columns<Device>>(
    () => [
      deviceHelper.accessor("name", {
        header: "Device",
        cell: ({ row }) => (
          <span className="flex gap-2 items-center font-bold">
            <Monitor size={16} className="text-muted-foreground" />
            {row.original.name}
          </span>
        ),
      }),
      deviceHelper.accessor("state", {
        header: "Status",
        // Lifecycle order, not alphabetical.
        sortFn: (a, b) =>
          states.indexOf(a.original.state) - states.indexOf(b.original.state),
        cell: ({ row }) => <Badge status={row.original.state} />,
      }),
      deviceHelper.accessor("public_key", {
        header: "Public key",
        enableSorting: false,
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
      }),
      deviceHelper.accessor((d) => d.owner ?? "", {
        id: "owner",
        header: "Enrolled by",
        cell: ({ row }) => (
          <span className="text-muted-foreground">
            {row.original.owner ?? "—"}
          </span>
        ),
      }),
      deviceHelper.accessor((d) => d.address ?? "", {
        id: "address",
        header: "Address",
        sortFn: (a, b) =>
          addressOrder(a.original.address) - addressOrder(b.original.address),
        cell: ({ row }) =>
          row.original.address ? (
            <code className="text-xs">{row.original.address}</code>
          ) : (
            <span className="text-muted-foreground">—</span>
          ),
      }),
      deviceHelper.accessor((d) => d.last_seen ?? "", {
        id: "last_seen",
        header: "Last seen",
        cell: ({ row }) => <LastSeen at={row.original.last_seen} />,
      }),
      deviceHelper.display({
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
      }),
    ],
    [],
  );
  const rows = useMemo(
    () =>
      data.filter(
        (d) =>
          (!filter || d.state === filter) &&
          (d.name.includes(q.toLowerCase()) ||
            (d.public_key ?? "").includes(q)),
      ),
    [data, filter, q],
  );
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
              onClick={() =>
                setSearch({ status: filter === s ? undefined : s })
              }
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
              onChange={(e) => setSearch({ q: e.target.value || undefined })}
              className="pl-9 w-full sm:w-72"
              placeholder="Search by name or public key"
            />
          </div>
          {filter && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setSearch({ status: undefined })}
            >
              Clear status <X />
            </Button>
          )}
          <span className="ml-auto text-muted-foreground text-sm">
            {rows.length} of {data.length} devices
          </span>
        </div>
        <DataTable
          label="Devices"
          data={rows}
          columns={columns}
          sorting={sortingFromParam(search.sort)}
          onSortingChange={(updater) => {
            const current = sortingFromParam(search.sort);
            const next =
              typeof updater === "function" ? updater(current) : updater;
            setSearch({ sort: sortingToParam(next) });
          }}
          empty={
            <div className="text-center p-12 text-muted-foreground text-sm">
              <KeyRound className="mx-auto mb-3 text-muted-foreground" />
              {error?.message ??
                (isPending
                  ? "Loading devices…"
                  : data.length
                    ? "No matches. Try clearing your filters."
                    : "Add a device to issue its enrollment key.")}
            </div>
          }
        />
      </Panel>
      {adding && <AddDevice close={() => setAdding(false)} />}
      {reviewing && (
        <Review device={reviewing} close={() => setReviewing(null)} />
      )}
    </>
  );
}
/** Sort key for 100.96.0.10 after 100.96.0.9; devices without an address last. */
function addressOrder(address: string | null) {
  if (!address) return Number.MAX_SAFE_INTEGER;
  return address.split(".").reduce((n, part) => n * 256 + Number(part), 0);
}
/** "3 min ago", with the exact local time on hover. */
function LastSeen({ at }: { at: string | null }) {
  if (!at) return <span className="text-muted-foreground">Never</span>;
  const seconds = Math.max(0, (Date.now() - new Date(at).getTime()) / 1000);
  const text =
    seconds < 60
      ? "Just now"
      : seconds < 3600
        ? `${Math.floor(seconds / 60)} min ago`
        : seconds < 86400
          ? `${Math.floor(seconds / 3600)} h ago`
          : new Date(at).toLocaleDateString();
  return (
    <time
      dateTime={at}
      title={new Date(at).toLocaleString()}
      className="text-muted-foreground whitespace-nowrap"
    >
      {text}
    </time>
  );
}
/** Home page for accounts with the user role: devices they enrolled from the agent. */
function MyDevices() {
  const me = useUser();
  const { data = noDevices, error, isPending } = useQuery(myDevicesQuery);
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
  const { data = noEntries, error, isPending } = useQuery(auditQuery);
  const { kind } = auditRoute.useSearch();
  const shown = kind ? data.filter((e) => e.kind === kind) : data;
  const filters = [
    { kind: undefined, label: "Everything" },
    { kind: "device", label: "Device changes" },
    { kind: "admin", label: "Accounts, sign-ins and access" },
  ] as const;
  return (
    <>
      <h1>Audit log</h1>
      <p className="mt-1 text-muted-foreground text-sm">
        Latest 200 changes to devices, accounts, sign-ins, groups and rules, in
        local time.
      </p>
      <div
        role="group"
        aria-label="Audit filter"
        className="mt-5 flex flex-wrap gap-2"
      >
        {filters.map((f) => (
          <Link
            key={f.label}
            from={auditRoute.fullPath}
            search={{ kind: f.kind }}
            activeOptions={{ exact: true, includeSearch: true }}
            className="audit-filter"
          >
            {f.label}
          </Link>
        ))}
      </div>
      <Panel>
        {error && (
          <p role="alert" className="p-6">
            {error.message}
          </p>
        )}
        {!shown.length && !error && (
          <p className="p-6">
            {isPending ? "Loading…" : "Nothing recorded yet."}
          </p>
        )}
        {shown.map((e) => (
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
    onSuccess: () => queryClient.invalidateQueries(groupsQuery),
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
    onSuccess: () => queryClient.invalidateQueries(rulesQuery),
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
const ruleHelper = columnHelper<Rule>();
/** Deleting a rule; its own mutation so each row shows its own pending state. */
function DeleteRule({ rule }: { rule: Rule }) {
  const remove = useMutation({
    mutationFn: () => api("rules/" + rule.id, undefined, "DELETE"),
    onSettled: () => queryClient.invalidateQueries(rulesQuery),
  });
  return (
    <div className="flex justify-end items-center gap-2">
      {remove.error && (
        <span role="alert" className="text-xs text-destructive">
          {remove.error.message}
        </span>
      )}
      <Button
        size="sm"
        variant="ghost"
        aria-label={`Delete rule ${rule.source.name} to ${rule.destination.name} ${traffic(rule)}`}
        disabled={remove.isPending}
        onClick={() => remove.mutate()}
      >
        <Trash2 /> Delete
      </Button>
    </div>
  );
}
const ruleColumns: Columns<Rule> = [
  ruleHelper.accessor((r) => r.source.name, {
    id: "source",
    header: "From",
    cell: (info) => <span className="font-bold">{info.getValue()}</span>,
  }),
  ruleHelper.accessor((r) => r.destination.name, {
    id: "destination",
    header: "To",
    cell: (info) => (
      <span className="font-bold whitespace-nowrap">
        <ArrowRight
          size={14}
          className="inline mr-2 text-muted-foreground"
          aria-hidden
        />
        {info.getValue()}
      </span>
    ),
  }),
  ruleHelper.accessor((r) => traffic(r), {
    id: "traffic",
    header: "Traffic",
    cell: (info) => (
      <span className="font-mono text-xs whitespace-nowrap">
        {info.getValue()}
      </span>
    ),
  }),
  ruleHelper.accessor("description", {
    header: "Description",
    enableSorting: false,
    cell: (info) => (
      <span className="text-muted-foreground">{info.getValue()}</span>
    ),
  }),
  ruleHelper.accessor("created_by", {
    header: "Added by",
    cell: (info) => (
      <span className="text-muted-foreground">{info.getValue()}</span>
    ),
  }),
  ruleHelper.display({
    id: "actions",
    header: () => <span className="sr-only">Actions</span>,
    cell: ({ row }) => <DeleteRule rule={row.original} />,
  }),
];
function Access() {
  const groups = useQuery(groupsQuery);
  const rules = useQuery(rulesQuery);
  const deleteGroup = useMutation({
    mutationFn: (id: string) => api("groups/" + id, undefined, "DELETE"),
    onSettled: () => queryClient.invalidateQueries(),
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
        {rules.error && (
          <p role="alert" className="p-4 text-sm text-destructive">
            {rules.error.message}
          </p>
        )}
        <DataTable
          label="Rules"
          data={allRules}
          columns={ruleColumns}
          empty={
            <p className="p-6 text-sm text-muted-foreground">
              {rules.isPending
                ? "Loading…"
                : "No rules yet, so approved devices have no peers."}
            </p>
          }
        />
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
      queryClient.invalidateQueries(usersQuery);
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
const accountHelper = columnHelper<Account>();
/** Enable or disable another account; its own mutation per row. */
function ToggleAccount({ account }: { account: Account }) {
  const toggle = useMutation({
    mutationFn: () =>
      api("users/" + account.id, { disabled: !account.disabled }),
    onSettled: () => queryClient.invalidateQueries(usersQuery),
  });
  return (
    <>
      {toggle.error && (
        <span role="alert" className="text-xs text-destructive">
          {toggle.error.message}
        </span>
      )}
      <Button
        size="sm"
        variant={account.disabled ? "outline" : "ghost"}
        disabled={toggle.isPending}
        onClick={() => toggle.mutate()}
      >
        {account.disabled ? "Enable" : "Disable"}
      </Button>
    </>
  );
}
function Users() {
  const me = useUser();
  const { data = noAccounts, error, isPending } = useQuery(usersQuery);
  const [adding, setAdding] = useState(false);
  const [resetting, setResetting] = useState<Account | null>(null);
  const columns = useMemo<Columns<Account>>(
    () => [
      accountHelper.accessor("username", {
        header: "Username",
        cell: (info) => <span className="font-bold">{info.getValue()}</span>,
      }),
      accountHelper.accessor("role", {
        header: "Role",
        cell: (info) => <span className="capitalize">{info.getValue()}</span>,
      }),
      accountHelper.accessor("disabled", {
        header: "Status",
        cell: (info) =>
          info.getValue() ? (
            <span className="rounded-full px-2.5 py-0.5 text-xs font-bold bg-(--state-revoked-bg) text-(--state-revoked)">
              Disabled
            </span>
          ) : (
            <span className="rounded-full px-2.5 py-0.5 text-xs font-bold bg-(--state-approved-bg) text-(--state-approved)">
              Active
            </span>
          ),
      }),
      accountHelper.accessor("created_at", {
        header: "Created",
        sortFn: "datetime",
        cell: (info) => (
          <span className="text-muted-foreground">
            {new Date(info.getValue()).toLocaleDateString()}
          </span>
        ),
      }),
      accountHelper.display({
        id: "actions",
        header: () => <span className="sr-only">Actions</span>,
        cell: ({ row }) => (
          <div className="flex justify-end items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() => setResetting(row.original)}
            >
              Reset password
            </Button>
            {row.original.username !== me.username && (
              <ToggleAccount account={row.original} />
            )}
          </div>
        ),
      }),
    ],
    [me.username],
  );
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
        {error && (
          <p role="alert" className="p-4 text-sm text-destructive">
            {error.message}
          </p>
        )}
        <DataTable
          label="Users"
          data={data}
          columns={columns}
          empty={isPending && <p className="p-6">Loading…</p>}
        />
      </Panel>
      {adding && <AddUser close={() => setAdding(false)} />}
      {resetting && (
        <ResetPassword account={resetting} close={() => setResetting(null)} />
      )}
    </>
  );
}
/** Router context: route loaders prefetch through the shared query client. */
type RouterContext = { queryClient: QueryClient };
const rootRoute = createRootRouteWithContext<RouterContext>()({
  component: Shell,
  notFoundComponent: () => (
    <div className="space-y-3">
      <h1>Page not found</h1>
      <p className="text-sm text-muted-foreground">
        There is nothing at {location.pathname}.
      </p>
      <Link to="/" className="font-bold">
        Back to devices
      </Link>
    </div>
  ),
  errorComponent: ({ error, reset }) => (
    <div className="space-y-3">
      <h1>Something went wrong</h1>
      <Alert>{error instanceof Error ? error.message : String(error)}</Alert>
      <Button variant="outline" onClick={reset}>
        Try again
      </Button>
    </div>
  ),
});
/**
 * Warm the cache for a page while its link is hovered or the route is entering.
 * Signed out, there is nothing to fetch: the sign-in form shows instead, and
 * signing in invalidates the router so these run again. Prefetching never
 * throws, so a failed request surfaces in the page's own error state.
 */
function whenSignedIn(load: () => Promise<unknown>) {
  return hasSession() ? load() : undefined;
}
type DeviceSearch = { q?: string; status?: Status; sort?: string };
const deviceSortable = new Set([
  "name",
  "state",
  "owner",
  "address",
  "last_seen",
]);
const homeRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  validateSearch: (search: Record<string, unknown>): DeviceSearch => {
    const sort = typeof search.sort === "string" ? search.sort : undefined;
    return {
      q: typeof search.q === "string" && search.q ? search.q : undefined,
      status: states.find((s) => s === search.status),
      sort:
        sort && deviceSortable.has(sort.replace(/^-/, "")) ? sort : undefined,
    };
  },
  loader: ({ context: { queryClient } }) =>
    whenSignedIn(() => queryClient.prefetchQuery(devicesQuery)),
  component: Home,
});
const overviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/overview",
  loader: ({ context: { queryClient } }) =>
    whenSignedIn(() =>
      Promise.all([
        queryClient.prefetchQuery(statsQuery),
        queryClient.prefetchQuery(devicesQuery),
      ]),
    ),
  component: () => (
    <AdminOnly>
      <Overview />
    </AdminOnly>
  ),
});
const accessRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/access",
  loader: ({ context: { queryClient } }) =>
    whenSignedIn(() =>
      Promise.all([
        queryClient.prefetchQuery(groupsQuery),
        queryClient.prefetchQuery(rulesQuery),
      ]),
    ),
  component: () => (
    <AdminOnly>
      <Access />
    </AdminOnly>
  ),
});
type AuditSearch = { kind?: "device" | "admin" };
const auditRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/audit",
  validateSearch: (search: Record<string, unknown>): AuditSearch => ({
    kind:
      search.kind === "device" || search.kind === "admin"
        ? search.kind
        : undefined,
  }),
  loader: ({ context: { queryClient } }) =>
    whenSignedIn(() => queryClient.prefetchQuery(auditQuery)),
  component: () => (
    <AdminOnly>
      <Audit />
    </AdminOnly>
  ),
});
const usersRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/users",
  loader: ({ context: { queryClient } }) =>
    whenSignedIn(() => queryClient.prefetchQuery(usersQuery)),
  component: () => (
    <AdminOnly>
      <Users />
    </AdminOnly>
  ),
});
const changelogRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/changelog",
  component: () => (
    <AdminOnly>
      <Changelog />
    </AdminOnly>
  ),
});
const router = createRouter({
  routeTree: rootRoute.addChildren([
    homeRoute,
    overviewRoute,
    accessRoute,
    auditRoute,
    usersRoute,
    changelogRoute,
  ]),
  context: { queryClient },
  // Hovering or focusing a nav link prefetches that page's data.
  defaultPreload: "intent",
  // Query owns caching; let every preload reach it.
  defaultPreloadStaleTime: 0,
});
declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
createRoot(document.getElementById("root")!).render(
  <ThemeProvider defaultTheme="dark">
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  </ThemeProvider>,
);

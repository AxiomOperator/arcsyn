// Overview: TanStack Charts views of registry state and recent audit activity.
import { useMemo, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { barX, barY, colorLegend, defineChart } from "@tanstack/charts";
import { Chart } from "@tanstack/charts/react";
import { scaleBand } from "@tanstack/charts/scales/band";
import { scaleLinear } from "@tanstack/charts/scales/linear";
import { scaleOrdinal } from "@tanstack/charts/scales/ordinal";
import { tooltip } from "@tanstack/charts/tooltip";
import { states, type Device, type Stats, type Status } from "./api";
import { devicesQuery, statsQuery } from "./queries";
import { DataTable, columnHelper } from "./data-table";

// Chart paints follow the theme through CSS variables (style.css), so a theme
// switch repaints without rebuilding definitions.
const stateFill: Record<Status, string> = {
  enrolling: "var(--chart-enrolling)",
  pending: "var(--chart-pending)",
  approved: "var(--chart-approved)",
  quarantined: "var(--chart-quarantined)",
  revoked: "var(--chart-revoked)",
};
const series = [
  "Device changes",
  "Access changes",
  "Account changes",
  "Sign-ins",
  "Failed sign-ins",
] as const;
type Series = (typeof series)[number];
const seriesKeys: Record<Series, keyof Omit<Stats["activity"][number], "day">> =
  {
    "Device changes": "device_changes",
    "Access changes": "access_changes",
    "Account changes": "account_changes",
    "Sign-ins": "sign_ins",
    "Failed sign-ins": "failed_sign_ins",
  };
const seriesColor = scaleOrdinal<string, string>()
  .domain(series)
  .range([
    "var(--chart-1)",
    "var(--chart-2)",
    "var(--chart-3)",
    "var(--chart-4)",
    "var(--chart-5)",
  ]);
const agentFill = {
  Online: "var(--chart-approved)",
  Stale: "var(--chart-pending)",
  "Never seen": "var(--chart-enrolling)",
} as const;

/** Counts are whole numbers; hide the fractional ticks a short axis can produce. */
const wholeNumbers = (value: number) =>
  Number.isInteger(value) ? value.toLocaleString() : "";
/** 90 as "90 seconds", 300 as "5 minutes". */
const duration = (seconds: number) =>
  seconds < 120 || seconds % 60
    ? `${seconds} seconds`
    : `${seconds / 60} minutes`;
/** "2026-12-23" (a UTC day) as "Dec 23". */
const dayLabel = (day: string) =>
  new Date(day + "T00:00:00Z").toLocaleDateString(undefined, {
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  });

type ActivityRow = { id: string; day: string; series: Series; count: number };
type CountRow = { id: string; label: string; count: number; fill: string };

function activityChart(rows: readonly ActivityRow[]) {
  return defineChart({
    marks: [
      barY(rows, {
        x: "day",
        y: "count",
        z: "series",
        color: "series",
        radius: { end: 2 },
        // A card-colored edge keeps adjacent pale segments apart in dark mode.
        stroke: "var(--card)",
        strokeWidth: 1,
      }),
    ],
    scales: {
      x: { scale: () => scaleBand<string>().padding(0.25) },
      y: {
        scale: scaleLinear,
        nice: true,
        grid: true,
        axis: { label: "Events", ticks: { format: wholeNumbers } },
      },
    },
    color: {
      scale: seriesColor,
      legend: colorLegend({ placement: "bottom" }),
    },
    tooltip,
  });
}
function countChart(rows: readonly CountRow[], label: string) {
  return defineChart({
    marks: [
      barX(rows, {
        x: "count",
        y: "label",
        fill: (r) => r.fill,
        radius: { end: 3 },
      }),
    ],
    scales: {
      x: {
        scale: scaleLinear,
        nice: true,
        grid: true,
        axis: { label, ticks: { format: wholeNumbers } },
      },
      y: { scale: () => scaleBand<string>().padding(0.3) },
    },
    tooltip,
  });
}

function Card({
  title,
  description,
  children,
}: {
  title: string;
  description: string;
  children: ReactNode;
}) {
  return (
    <section className="bg-card border border-border rounded-lg shadow-xs p-5 chart-card">
      <h2 className="text-lg font-bold">{title}</h2>
      <p className="mt-1 mb-4 text-sm text-muted-foreground">{description}</p>
      {children}
    </section>
  );
}
/** Exact values behind a chart, for readers who cannot or prefer not to hover. */
function Values({ children }: { children: ReactNode }) {
  return (
    <details className="mt-3 text-sm">
      <summary className="cursor-pointer text-muted-foreground">
        Show values
      </summary>
      <div className="mt-2 border border-border rounded-lg overflow-hidden">
        {children}
      </div>
    </details>
  );
}
function Status({ text }: { text: string }) {
  return (
    <p className="py-16 text-center text-sm text-muted-foreground">{text}</p>
  );
}

const countColumns = (name: string) => {
  const c = columnHelper<CountRow>();
  return [
    c.accessor("label", { header: name }),
    c.accessor("count", { header: "Count" }),
  ];
};
const stateColumns = countColumns("Status");
const agentColumns = countColumns("Agent");
type ActivityTableRow = Stats["activity"][number] & { id: string };
const activityHelper = columnHelper<ActivityTableRow>();
const activityColumns = [
  activityHelper.accessor("day", {
    header: "Day (UTC)",
    cell: (info) => dayLabel(info.getValue()),
  }),
  ...series.map((s) => activityHelper.accessor(seriesKeys[s], { header: s })),
];

export function Overview() {
  const stats = useQuery(statsQuery);
  const devices = useQuery(devicesQuery);

  const activity = useMemo(() => {
    const days = stats.data?.activity ?? [];
    return days.flatMap((d) =>
      series.map((s) => ({
        id: d.day + s,
        day: dayLabel(d.day),
        series: s,
        count: d[seriesKeys[s]],
      })),
    );
  }, [stats.data]);
  const activityDefinition = useMemo(() => activityChart(activity), [activity]);
  const total = activity.reduce((sum, r) => sum + r.count, 0);

  const byState = useMemo(() => {
    const list: readonly Device[] = devices.data ?? [];
    return states.map((s) => ({
      id: s,
      label: s,
      count: list.filter((d) => d.state === s).length,
      fill: stateFill[s],
    }));
  }, [devices.data]);
  const stateDefinition = useMemo(
    () => countChart(byState, "Devices"),
    [byState],
  );

  const agents = useMemo(() => {
    const a = stats.data?.agents ?? { online: 0, stale: 0, never: 0 };
    const rows: CountRow[] = (
      [
        ["Online", a.online],
        ["Stale", a.stale],
        ["Never seen", a.never],
      ] as const
    ).map(([label, count]) => ({
      id: label,
      label,
      count,
      fill: agentFill[label],
    }));
    return rows;
  }, [stats.data]);
  const agentDefinition = useMemo(
    () => countChart(agents, "Devices"),
    [agents],
  );
  const onlineWindow = stats.data
    ? duration(stats.data.online_window_seconds)
    : "";

  return (
    <>
      <h1>Overview</h1>
      <p className="mt-1 text-sm text-muted-foreground">
        Registry state now and audit activity over the last{" "}
        {stats.data?.days ?? 14} days. Updates every 15 seconds.
      </p>
      <div className="mt-6 grid gap-5 lg:grid-cols-2">
        <div className="lg:col-span-2">
          <Card
            title="Audit activity"
            description={`Events recorded per day (UTC), by kind: ${total.toLocaleString()} in total.`}
          >
            {stats.error ? (
              <Status text={stats.error.message} />
            ) : stats.isPending ? (
              <Status text="Loading…" />
            ) : (
              <Chart
                definition={activityDefinition}
                height={300}
                ariaLabel="Audit events per day by kind"
                ariaDescription={`Stacked bars for the last ${stats.data.days} days: device changes, access changes, account changes, sign-ins and failed sign-ins.`}
              />
            )}
            {stats.data && (
              <Values>
                <DataTable
                  label="Audit events per day"
                  data={stats.data.activity.map((d) => ({ ...d, id: d.day }))}
                  columns={activityColumns}
                />
              </Values>
            )}
          </Card>
        </div>
        <Card
          title="Devices by status"
          description="Every device record, including revoked ones."
        >
          {devices.error ? (
            <Status text={devices.error.message} />
          ) : devices.isPending ? (
            <Status text="Loading…" />
          ) : (
            <Chart
              definition={stateDefinition}
              height={240}
              ariaLabel="Devices by status"
            />
          )}
          <Values>
            <DataTable
              label="Devices by status"
              data={byState}
              columns={stateColumns}
            />
          </Values>
        </Card>
        <Card
          title="Agent check-ins"
          description={`Devices with a key, not revoked. Online means a check-in within ${onlineWindow}.`}
        >
          {stats.error ? (
            <Status text={stats.error.message} />
          ) : stats.isPending ? (
            <Status text="Loading…" />
          ) : (
            <Chart
              definition={agentDefinition}
              height={240}
              ariaLabel="Agents by check-in freshness"
            />
          )}
          <Values>
            <DataTable
              label="Agents by check-in freshness"
              data={agents}
              columns={agentColumns}
            />
          </Values>
        </Card>
      </div>
    </>
  );
}

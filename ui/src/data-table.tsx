// The console's tables: TanStack Table v9 with sorting, rendered as semantic HTML.
import type { ReactNode } from "react";
import {
  createColumnHelper,
  createSortedRowModel,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_basic,
  sortFn_datetime,
  sortFn_text,
  tableFeatures,
  useTable,
  type ColumnDef,
  type OnChangeFn,
  type SortingState,
} from "@tanstack/react-table";
import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react";

/** Every console table sorts on the client; the lists are small. */
export const features = tableFeatures({
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: {
    alphanumeric: sortFn_alphanumeric,
    basic: sortFn_basic,
    datetime: sortFn_datetime,
    text: sortFn_text,
  },
});
export type Features = typeof features;
export type Columns<T extends object> = ColumnDef<Features, T, any>[];
export const columnHelper = <T extends object>() =>
  createColumnHelper<Features, T>();

export function DataTable<T extends { id: string }>({
  label,
  data,
  columns,
  sorting,
  onSortingChange,
  empty,
}: {
  /** Accessible name of the table. */
  label: string;
  data: T[];
  columns: Columns<T>;
  /** Controlled sorting, for example from URL search params. Uncontrolled when omitted. */
  sorting?: SortingState;
  onSortingChange?: OnChangeFn<SortingState>;
  /** Shown in place of the body when there are no rows. */
  empty?: ReactNode;
}) {
  const table = useTable({
    features,
    columns,
    data,
    // Key rows by record, not position: lists re-sort as they change, and index
    // keys would let a click land on whichever record moved into that row.
    getRowId: (row) => row.id,
    ...(sorting && onSortingChange
      ? { state: { sorting }, onSortingChange }
      : {}),
  });
  const rows = table.getRowModel().rows;
  return (
    <>
      {/* relative: keeps sr-only headers inside the scroll area on narrow screens. */}
      <div className="relative overflow-auto">
        <table aria-label={label}>
          <thead>
            {table.getHeaderGroups().map((group) => (
              <tr key={group.id}>
                {group.headers.map((header) => {
                  const column = header.column;
                  const sorted = column.getIsSorted();
                  return (
                    <th
                      key={header.id}
                      aria-sort={
                        sorted === "asc"
                          ? "ascending"
                          : sorted === "desc"
                            ? "descending"
                            : undefined
                      }
                    >
                      {header.isPlaceholder ? null : column.getCanSort() ? (
                        <button
                          type="button"
                          className="inline-flex items-center gap-1 font-bold cursor-pointer hover:text-foreground"
                          onClick={column.getToggleSortingHandler()}
                        >
                          <table.FlexRender header={header} />
                          {sorted === "asc" ? (
                            <ArrowUp size={13} aria-hidden />
                          ) : sorted === "desc" ? (
                            <ArrowDown size={13} aria-hidden />
                          ) : (
                            <ArrowUpDown
                              size={13}
                              aria-hidden
                              className="opacity-40"
                            />
                          )}
                        </button>
                      ) : (
                        <table.FlexRender header={header} />
                      )}
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id}>
                {row.getAllCells().map((cell) => (
                  <td key={cell.id}>
                    <table.FlexRender cell={cell} />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!rows.length && empty}
    </>
  );
}

/** URL form of a single-column sort: "name" ascending, "-name" descending. */
export function sortingFromParam(param: string | undefined): SortingState {
  if (!param) return [];
  const desc = param.startsWith("-");
  return [{ id: desc ? param.slice(1) : param, desc }];
}
export function sortingToParam(sorting: SortingState): string | undefined {
  const first = sorting[0];
  return first ? (first.desc ? "-" : "") + first.id : undefined;
}

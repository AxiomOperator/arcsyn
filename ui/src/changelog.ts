// The change log's source of truth is comparison.md at the repository root. It is
// bundled at build time, so the console always shows the log it shipped with.
// AGENTS.md defines the entry format this parser reads.
import source from "../../comparison.md?raw";

export type Release = {
  version?: string;
  date?: string;
  commit?: string;
  breaking: boolean;
  notes: string;
};
export type Component = {
  name: string;
  version?: string;
  covers?: string;
  releases: Release[];
};

/** Text of a "## heading" section, up to the next "## " heading. */
function section(markdown: string, heading: string) {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const start = lines.findIndex((l) => l.trim() === "## " + heading);
  if (start < 0) return [];
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((l) => l.startsWith("## "));
  return end < 0 ? rest : rest.slice(0, end);
}

function cells(row: string) {
  return row
    .trim()
    .replace(/^\||\|$/g, "")
    .split("|")
    .map((c) => c.trim());
}

// "**0.2.0** (2026-12-23, `074a810`) **Breaking:** notes" or "2026-12-23 (`074a810`): notes"
const entry =
  /^(?:\*\*(\d+\.\d+\.\d+)\*\*)?\s*(\d{4}-\d{2}-\d{2})?\s*(?:\(([^)]*)\))?\s*(\*\*Breaking:\*\*)?:?\s*(.*)$/;

function release(text: string): Release {
  const [, version, bareDate, meta = "", breaking, notes] = entry.exec(text)!;
  const parts = meta.split(",").map((p) => p.trim());
  return {
    version,
    date: bareDate ?? parts.find((p) => /^\d{4}-\d{2}-\d{2}$/.test(p)),
    commit: parts.find((p) => p.startsWith("`"))?.replaceAll("`", ""),
    breaking: Boolean(breaking),
    notes: notes.trim(),
  };
}

export function parse(markdown: string): Component[] {
  const versions = new Map<string, { version: string; covers: string }>();
  for (const row of section(markdown, "Versions").filter((l) =>
    l.trim().startsWith("|"),
  )) {
    const [name, version, covers] = cells(row);
    if (/^\d+\.\d+\.\d+$/.test(version ?? ""))
      versions.set(name, { version, covers });
  }
  const components: Component[] = [];
  for (const line of section(markdown, "Change log")) {
    if (line.startsWith("### ")) {
      const name = line.slice(4).trim();
      components.push({ name, ...versions.get(name), releases: [] });
    } else if (line.startsWith("- ") && components.length) {
      components.at(-1)!.releases.push(release(line.slice(2)));
    } else if (/^\s+\S/.test(line) && components.at(-1)?.releases.length) {
      // A wrapped bullet continues the previous entry.
      components.at(-1)!.releases.at(-1)!.notes += " " + line.trim();
    }
  }
  return components;
}

export const changelog = parse(source);

import { expect, test } from "bun:test";

import { formatResultSummary, updateResultNotification } from "../src/pages/Database";

const currentUpdate = {
  status: "up_to_date",
  stdout: "",
  stderr: "",
  exit_code: 0,
  databases_updated: 0,
  error_message: null,
  update_method: "manual",
  updated_databases: [],
  up_to_date_databases: ["daily.cvd"],
  rate_limited_databases: {},
} satisfies Parameters<typeof formatResultSummary>[0];

test("renders a rate limit as a warning even when FreshClam exits successfully", () => {
  const warning = {
    ...currentUpdate,
    status: "warning",
    other_rate_limits: [
      { origin: "https://signatures.example", cooldown: null },
      { origin: null, cooldown: "2026-11-30 17:00:00" },
    ],
  } satisfies Parameters<typeof formatResultSummary>[0];

  expect(updateResultNotification(warning)).toEqual(["Database update completed with rate limit warnings", "warning"]);
  expect(formatResultSummary(warning)).toContain("Status: Warning");
  expect(formatResultSummary(warning)).toContain("Already current: daily.cvd");
  expect(formatResultSummary(warning)).toContain("Rate limited: https://signatures.example");
  expect(formatResultSummary(warning)).toContain("Rate limited until 2026-11-30 17:00:00");
});

test("keeps the success notification for an update with no warnings", () => {
  expect(updateResultNotification(currentUpdate)).toEqual(["Database is already up to date", "success"]);
});

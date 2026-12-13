// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { setTimeout as wait } from "node:timers/promises";
import { pathToFileURL } from "node:url";

const MAX_ATTEMPTS = 12;
const DEFAULT_RATE_LIMIT_DELAY_MS = 60_000;
const INDEX_RETRY_DELAY_MS = 15_000;
const RETRY_CLOCK_MARGIN_MS = 10_000;
const MAX_TIMER_DELAY_MS = 2_147_483_647;

function retryDelayMs(output, now) {
  if (/\b(?:status|HTTP(?: status)?) 429\b/iu.test(output)) {
    const retryDate = /try again after ([^\r\n.]+ GMT)\b/iu.exec(output)?.[1];
    const retryAt = Date.parse(retryDate ?? "");
    if (!Number.isFinite(retryAt)) return DEFAULT_RATE_LIMIT_DELAY_MS;
    const delay = Math.max(retryAt - now + RETRY_CLOCK_MARGIN_MS, RETRY_CLOCK_MARGIN_MS);
    return delay <= MAX_TIMER_DELAY_MS ? delay : null;
  }

  // A duplicate upload response can precede index visibility. The publisher
  // rechecks the index and requires the preflight checksum on every attempt.
  if (/\b(?:status|HTTP(?: status)?) (?:400|409)\b[^\r\n]*\balready (?:uploaded|published|exists)\b/iu.test(output) ||
      /^crates\.io did not confirm reallyme-mdoc-reader(?:-[a-z]+)*$/mu.test(output)) {
    return INDEX_RETRY_DELAY_MS;
  }
  return null;
}

function runPublisher() {
  const result = spawnSync(process.execPath, ["scripts/publish_crates_in_order.mjs", "publish"], {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
  process.stdout.write(result.stdout ?? "");
  process.stderr.write(result.stderr ?? "");
  if (result.error) throw result.error;
  return result;
}

export async function publishWithRetries({ publish = runPublisher, sleep = wait, now = Date.now } = {}) {
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
    const { status, stdout, stderr } = publish();
    if (status === 0) return 0;
    const delay = retryDelayMs(`${stdout ?? ""}\n${stderr ?? ""}`, now());
    if (delay === null) return status ?? 1;
    if (attempt === MAX_ATTEMPTS) {
      console.error("crates.io publication retry limit reached");
      return status ?? 1;
    }
    console.log(`Retrying crates.io publication in ${Math.ceil(delay / 1_000)} seconds`);
    await sleep(delay);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exitCode = await publishWithRetries();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

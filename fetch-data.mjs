/**
 * Reads App Store Connect and writes data.json for the widget to fetch.
 * Runs in GitHub Actions. No npm dependencies.
 *
 * Environment (set as GitHub repository secrets):
 *   ASC_KEY_ID         Key ID from App Store Connect
 *   ASC_ISSUER_ID      Issuer ID from App Store Connect
 *   ASC_PRIVATE_KEY    Contents of the .p8 file, BEGIN/END lines included
 *   ASC_VENDOR_NUMBER  Optional. Without it, app status still works but
 *                      download numbers are skipped.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";

const ASC_BASE = "https://api.appstoreconnect.apple.com";
const OUT = "data.json";
const HISTORY_DAYS = 30;
const ALWAYS_REFETCH = 3; // Apple sometimes restates the most recent days
const RETRY_UNPUBLISHED_WITHIN = 7; // after a week, an absent report is never coming
const MAX_MONTHS = 60; // how far back the lifetime total will look
const STOP_AFTER_EMPTY_MONTHS = 6; // a run this long means we are past the first release
const RETRY_EMPTY_MONTHS = 3; // an empty month older than this will stay empty

const { ASC_KEY_ID, ASC_ISSUER_ID, ASC_PRIVATE_KEY, ASC_VENDOR_NUMBER } = process.env;

for (const [name, value] of Object.entries({ ASC_KEY_ID, ASC_ISSUER_ID, ASC_PRIVATE_KEY })) {
  if (!value) {
    console.error(`Missing secret ${name}. Add it under Settings > Secrets and variables > Actions.`);
    process.exit(1);
  }
}

/* ------------------------------------------------------------------ auth */

const utf8 = (s) => new TextEncoder().encode(s);

function b64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

async function signToken() {
  const body = ASC_PRIVATE_KEY.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  if (!body) throw new Error("ASC_PRIVATE_KEY does not look like a PEM private key.");

  const key = await crypto.subtle.importKey(
    "pkcs8",
    Buffer.from(body, "base64"),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );

  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "ES256", kid: ASC_KEY_ID, typ: "JWT" };
  const payload = { iss: ASC_ISSUER_ID, iat: now, exp: now + 900, aud: "appstoreconnect-v1" };
  const input = `${b64url(utf8(JSON.stringify(header)))}.${b64url(utf8(JSON.stringify(payload)))}`;

  // WebCrypto signs ECDSA as raw r||s, which is what JWS needs. Converting to
  // DER here is the usual cause of a 401 from Apple.
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, utf8(input));
  return `${input}.${b64url(sig)}`;
}

let token = null;
async function ascGet(path, accept = "application/json") {
  token ??= await signToken();
  const url = path.startsWith("http") ? path : `${ASC_BASE}${path}`;
  return fetch(url, { headers: { Authorization: `Bearer ${token}`, Accept: accept } });
}

function describeError(status, body, path) {
  let detail = "";
  try {
    const parsed = JSON.parse(body);
    if (Array.isArray(parsed.errors)) {
      detail = parsed.errors.map((e) => [e.title, e.detail].filter(Boolean).join(": ")).join(" | ");
    }
  } catch {
    detail = body.slice(0, 200);
  }
  const hint =
    status === 401
      ? " Check ASC_KEY_ID and ASC_ISSUER_ID, and that ASC_PRIVATE_KEY holds the whole .p8 file."
      : status === 403
        ? " The key's role may not cover this. Sales reports need Sales and Reports, or Admin."
        : "";
  return `App Store Connect returned ${status} for ${path}.${detail ? ` ${detail}` : ""}${hint}`;
}

async function ascJson(path) {
  const res = await ascGet(path);
  if (!res.ok) throw new Error(describeError(res.status, await res.text().catch(() => ""), path));
  return res.json();
}

/* ------------------------------------------------------------------ apps */

// On the App Store right now.
const LIVE = new Set(["READY_FOR_DISTRIBUTION", "READY_FOR_SALE", "PREORDER_READY_FOR_SALE"]);

// Superseded or withdrawn: not live, and not work in progress either.
const INACTIVE = new Set([
  "REPLACED_WITH_NEW_VERSION",
  "REMOVED_FROM_SALE",
  "DEVELOPER_REMOVED_FROM_SALE",
  "NOT_APPLICABLE",
]);

const pretty = (code) =>
  code
    .toLowerCase()
    .split("_")
    .map((w) => w[0].toUpperCase() + w.slice(1))
    .join(" ");

async function loadApps() {
  const apps = [];
  let next = "/v1/apps?fields[apps]=name,bundleId,sku&limit=200";
  while (next && apps.length < 400) {
    const page = await ascJson(next);
    for (const item of page.data ?? []) {
      apps.push({
        appleId: item.id,
        name: item.attributes?.name ?? null,
        bundleId: item.attributes?.bundleId ?? null,
        sku: item.attributes?.sku ?? null,
      });
    }
    next = page.links?.next ?? null;
  }

  for (const app of apps) {
    try {
      // Several versions, not just the newest: an app that is live while a new
      // version is being drafted has the draft as its newest row, and reading
      // only that would report a live app as not live.
      const page = await ascJson(
        `/v1/apps/${app.appleId}/appStoreVersions?limit=10` +
          `&fields[appStoreVersions]=versionString,appVersionState,appStoreState,platform`,
      );

      const versions = (page.data ?? []).map((v) => ({
        version: v.attributes?.versionString ?? null,
        platform: v.attributes?.platform ?? null,
        // appStoreState is deprecated in favour of appVersionState, and a
        // response may carry either or both. Prefer the current field.
        state: v.attributes?.appVersionState || v.attributes?.appStoreState || null,
      }));

      if (!versions.length) {
        Object.assign(app, {
          version: null, status: "No version yet", live: false,
          liveVersion: null, pendingVersion: null, pendingStatus: null,
        });
        continue;
      }

      const live = versions.find((v) => v.state && LIVE.has(v.state)) ?? null;
      const pending =
        versions.find((v) => v.state && !LIVE.has(v.state) && !INACTIVE.has(v.state)) ?? null;

      // The headline the widget shows: what is happening now matters more than
      // the fact that an already-live app is still live.
      const status = pending
        ? live
          ? `${pretty(pending.state)} · ${live.version} live`
          : pretty(pending.state)
        : live
          ? "Live on the App Store"
          : pretty(versions[0].state ?? "UNKNOWN");

      Object.assign(app, {
        version: live?.version ?? versions[0].version ?? null,
        platform: versions[0].platform ?? null,
        live: Boolean(live),
        liveVersion: live?.version ?? null,
        pendingVersion: pending?.version ?? null,
        pendingStatus: pending ? pretty(pending.state) : null,
        status,
      });
    } catch (err) {
      console.error(`  status for ${app.name}: ${err.message}`);
      Object.assign(app, {
        version: null, status: "Unknown", live: false,
        liveVersion: null, pendingVersion: null, pendingStatus: null,
      });
    }
  }

  return apps;
}

/* ------------------------------------------------------------- downloads */

const isoDay = (daysAgo) =>
  new Date(Date.now() - daysAgo * 86400000).toISOString().slice(0, 10);

/** Codes starting 1 are first-time downloads, 3 redownloads, 7 updates. */
const bucket = (type) =>
  type[0] === "1" ? "first" : type[0] === "3" ? "re" : type[0] === "7" ? "update" : "other";

function parseTsv(tsv) {
  const lines = tsv.split(/\r?\n/).filter((l) => l.trim());
  if (lines.length < 2) return [];
  const header = lines[0].split("\t").map((h) => h.trim());
  const at = (name) => header.indexOf(name);
  const [iType, iUnits, iTitle, iSku, iId] = [
    at("Product Type Identifier"),
    at("Units"),
    at("Title"),
    at("SKU"),
    at("Apple Identifier"),
  ];

  return lines.slice(1).map((line) => {
    const f = line.split("\t");
    const units = Number(iUnits >= 0 ? f[iUnits] : 0);
    return {
      type: iType >= 0 ? (f[iType] ?? "").trim() : "",
      units: Number.isFinite(units) ? units : 0,
      title: iTitle >= 0 ? (f[iTitle] ?? "").trim() : "",
      sku: iSku >= 0 ? (f[iSku] ?? "").trim() : "",
      appleId: iId >= 0 ? (f[iId] ?? "").trim() : "",
    };
  });
}

/** The filter[version] spelling this account accepts, per report frequency. */
const workingVersion = {};

/**
 * One Sales and Trends report. `date` is YYYY-MM-DD for DAILY and YYYY-MM for
 * MONTHLY. Returns published:false when Apple has no report for that period.
 */
async function fetchReport(frequency, date) {
  const base = {
    "filter[frequency]": frequency,
    "filter[reportType]": "SALES",
    "filter[reportSubType]": "SUMMARY",
    "filter[vendorNumber]": ASC_VENDOR_NUMBER,
    "filter[reportDate]": date,
  };

  // Apple has required filter[version] on some accounts and rejected it on
  // others, so try the documented values and then without it. Once a spelling
  // has worked, reuse it: a later 400 then means Apple has no report for that
  // period, and there is no point asking twice more to find that out.
  let detail = "";
  const known = workingVersion[frequency];
  const spellings = known === undefined ? ["1_1", "1_0", null] : [known];

  for (const version of spellings) {
    const params = new URLSearchParams(base);
    if (version) params.set("filter[version]", version);

    const res = await ascGet(`/v1/salesReports?${params}`, "application/a-gzip");
    if (res.status === 404) return { date, rows: [], published: false };
    if (res.ok) {
      workingVersion[frequency] = version;
      const buf = Buffer.from(await res.arrayBuffer());
      return { date, rows: parseTsv(gunzipSync(buf).toString("utf8")), published: true };
    }

    const body = await res.text().catch(() => "");
    // Anything but a 400 is a real problem: bad credentials, a wrong vendor
    // number, rate limiting. Those are worth stopping for.
    if (res.status !== 400) {
      throw new Error(describeError(res.status, body, "/v1/salesReports"));
    }
    detail = body;
  }

  // Every spelling came back 400. Apple answers that way for a period it has
  // no report for at all — before the first app shipped, and quiet spells — so
  // this is an ordinary empty period, not a failure.
  return { date, rows: [], published: false, detail };
}

function summarise(rows) {
  const perApp = {};
  let first = 0;
  let re = 0;
  for (const row of rows) {
    const b = bucket(row.type);
    if (b !== "first" && b !== "re") continue;
    const key = row.appleId || row.sku || row.title || "unknown";
    perApp[key] ??= { first: 0, re: 0 };
    if (b === "first") {
      perApp[key].first += row.units;
      first += row.units;
    } else {
      perApp[key].re += row.units;
      re += row.units;
    }
  }
  return { first, re, perApp };
}

/* ------------------------------------------------------------------ main */

function readPrevious() {
  try {
    return JSON.parse(readFileSync(OUT, "utf8"));
  } catch {
    return null;
  }
}

const previous = readPrevious();
const knownDays = new Map((previous?.daily ?? []).map((d) => [d.date, d]));

/**
 * A day is settled once Apple has published it and it is no longer recent
 * enough to be restated. A day Apple never published is settled too, after a
 * week — otherwise every day before an app launched is refetched forever.
 */
function isSettled(cached, index) {
  if (!cached) return false;
  if (index < ALWAYS_REFETCH) return false;
  if (!cached.published) return index >= RETRY_UNPUBLISHED_WITHIN;
  // A day written by an older version of this script can be missing its
  // per-app split. Trusting it would quietly drop those downloads from every
  // per-app total, so fetch it again instead.
  if (!cached.perApp) return false;
  return true;
}

console.log("Reading apps...");
const apps = await loadApps();
console.log(`  ${apps.length} app(s)`);

const daily = [];
let downloadsError = null;
let loggedDetail = false;

if (!ASC_VENDOR_NUMBER) {
  console.log("No ASC_VENDOR_NUMBER set, skipping downloads.");
  downloadsError = "No vendor number set, so download numbers are unavailable.";
} else {
  console.log("Reading downloads...");
  // Day 0 is today, whose report does not exist yet.
  const wanted = Array.from({ length: HISTORY_DAYS }, (_, i) => isoDay(i + 1));
  let failures = 0;

  for (const [index, day] of wanted.entries()) {
    const cached = knownDays.get(day);
    if (isSettled(cached, index)) {
      daily.push(cached);
      continue;
    }
    try {
      const report = await fetchReport("DAILY", day);
      const { first, re, perApp } = summarise(report.rows);
      daily.push({
        date: day,
        firstTime: first,
        redownloads: re,
        total: first + re,
        published: report.published,
        perApp,
      });
      if (!report.published) {
        console.log(`  ${day}: no report`);
        // Log Apple's own wording once, so an unexpected cause is visible in
        // the run log without 30 repeats of it.
        if (report.detail && !loggedDetail) {
          loggedDetail = true;
          console.log(`    (Apple said: ${report.detail.slice(0, 200)})`);
        }
      }
    } catch (err) {
      failures++;
      console.error(`  ${day}: ${err.message}`);
      if (cached) daily.push(cached);
      // One bad day is noise; a wall of them is a real problem worth surfacing.
      if (failures >= 3) {
        downloadsError = err.message;
        break;
      }
    }
  }
}

daily.sort((a, b) => (a.date < b.date ? -1 : 1));

/* -------------------------------------------------------------- lifetime */

const monthKey = (d) => d.toISOString().slice(0, 7);
const thisMonth = monthKey(new Date());

/** The months before this one, newest first. */
function previousMonths(count) {
  const anchor = new Date();
  anchor.setUTCDate(1);
  anchor.setUTCHours(12, 0, 0, 0);
  return Array.from({ length: count }, (_, i) => {
    const m = new Date(anchor);
    m.setUTCMonth(m.getUTCMonth() - (i + 1));
    return monthKey(m);
  });
}

const knownMonths = new Map(Object.entries(previous?.monthly ?? {}));
const monthly = {};

// Lifetime comes from monthly reports, not daily ones: one request a month
// instead of one a day, so the whole history costs a handful of calls.
if (ASC_VENDOR_NUMBER && !downloadsError) {
  console.log("Reading monthly totals...");
  let emptyRun = 0;
  let fetched = 0;

  for (const [index, month] of previousMonths(MAX_MONTHS).entries()) {
    const cached = knownMonths.get(month);
    // A published month never changes again. An empty one older than a few
    // months is from before the first release and will stay empty.
    const settled = cached && (cached.published || index >= RETRY_EMPTY_MONTHS);

    let entry = cached;
    if (!settled) {
      try {
        const report = await fetchReport("MONTHLY", month);
        const { first, re, perApp } = summarise(report.rows);
        entry = { firstTime: first, redownloads: re, published: report.published, perApp };
        fetched++;
      } catch (err) {
        console.error(`  ${month}: ${err.message}`);
        entry ??= { firstTime: 0, redownloads: 0, published: false, perApp: {} };
      }
    }

    monthly[month] = entry;
    emptyRun = entry.published ? 0 : emptyRun + 1;
    if (emptyRun >= STOP_AFTER_EMPTY_MONTHS) break;
  }
  console.log(`  ${Object.keys(monthly).length} month(s), ${fetched} fetched`);

  // Early in a new month Apple has not published last month's report yet. The
  // daily window still reaches most of it, so fill from there rather than drop
  // a whole month out of the lifetime total. The monthly report replaces this
  // as soon as it appears.
  const lastMonth = previousMonths(1)[0];
  if (monthly[lastMonth] && !monthly[lastMonth].published) {
    const days = daily.filter((d) => d.date.startsWith(lastMonth) && d.published);
    if (days.length) {
      monthly[lastMonth] = {
        firstTime: days.reduce((s, d) => s + d.firstTime, 0),
        redownloads: days.reduce((s, d) => s + d.redownloads, 0),
        published: false,
        fromDaily: true,
        perApp: days.reduce((acc, d) => {
          for (const [k, v] of Object.entries(d.perApp ?? {})) {
            acc[k] ??= { first: 0, re: 0 };
            acc[k].first += v.first ?? 0;
            acc[k].re += v.re ?? 0;
          }
          return acc;
        }, {}),
      };
    }
  }
}

// The current month is never in the monthly reports, so it comes from daily.
const monthToDate = daily.filter((d) => d.date.startsWith(thisMonth));

const sumMonths = (pick) => Object.values(monthly).reduce((s, m) => s + (pick(m) || 0), 0);

const lifetime = {
  firstTime:
    sumMonths((m) => m.firstTime) + monthToDate.reduce((s, d) => s + (d.firstTime || 0), 0),
  redownloads:
    sumMonths((m) => m.redownloads) + monthToDate.reduce((s, d) => s + (d.redownloads || 0), 0),
  // True once we walked back far enough to run out of reports, so the figure
  // really does reach the first release rather than stopping at a cap.
  complete: Object.keys(monthly).length < MAX_MONTHS,
  since: Object.entries(monthly).filter(([, m]) => m.published || m.fromDaily).map(([k]) => k).sort()[0] ?? thisMonth,
};

const appLifetime = (appleId, sku) =>
  sumMonths((m) => m.perApp?.[appleId]?.first ?? m.perApp?.[sku]?.first ?? 0) +
  monthToDate.reduce((s, d) => s + (d.perApp?.[appleId]?.first ?? d.perApp?.[sku]?.first ?? 0), 0);

const windowSum = (days, pick) =>
  daily.slice(-days).reduce((sum, d) => sum + (pick(d) || 0), 0);

const perAppWindow = (appleId, sku, days) =>
  daily.slice(-days).reduce((sum, d) => {
    const entry = d.perApp?.[appleId] ?? d.perApp?.[sku];
    return sum + (entry?.first ?? 0);
  }, 0);

const published = daily.filter((d) => d.published);
const latestDay = published.length ? published[published.length - 1].date : null;
const latest = published[published.length - 1];

for (const app of apps) {
  app.downloads = {
    latestDay: latest ? (latest.perApp?.[app.appleId]?.first ?? latest.perApp?.[app.sku]?.first ?? 0) : null,
    last7: perAppWindow(app.appleId, app.sku, 7),
    last30: perAppWindow(app.appleId, app.sku, 30),
    lifetime: appLifetime(app.appleId, app.sku),
  };
}

apps.sort((a, b) => (b.downloads.last30 ?? 0) - (a.downloads.last30 ?? 0));

const data = {
  updated: new Date().toISOString(),
  latestDay,
  totals: {
    latestDay: latest ? latest.firstTime : null,
    last7: windowSum(7, (d) => d.firstTime),
    last30: windowSum(30, (d) => d.firstTime),
    redownloads7: windowSum(7, (d) => d.redownloads),
    lifetime: lifetime.firstTime,
    lifetimeRedownloads: lifetime.redownloads,
  },
  lifetime,
  apps: apps.map(({ sku, statusCode, ...rest }) => rest),
  // perApp is kept because this file is also the cache the next run reads.
  daily,
  monthly,
  ...(downloadsError ? { downloadsError } : {}),
  note: "Apple publishes each day's sales report the next morning, so today is never included.",
};

writeFileSync(OUT, `${JSON.stringify(data, null, 2)}\n`);
console.log(`Wrote ${OUT}: ${apps.length} app(s), ${published.length} day(s) of downloads.`);

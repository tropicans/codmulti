import http from "node:http";
import { randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import {
	formatAccountLabel,
	formatCooldown,
	formatWaitTime,
	extractAccountEmail,
	extractAccountId,
	getAccountIdCandidates,
	sanitizeEmail,
	selectBestAccountCandidate,
} from "../../accounts.js";
import {
	createAuthorizationFlow,
	exchangeAuthorizationCode,
	REDIRECT_URI,
} from "../../auth/auth.js";
import { openBrowserUrl } from "../../auth/browser.js";
import { setCodexCliActiveSelection } from "../../codex-cli/writer.js";
import {
	loadDashboardDisplaySettings,
	saveDashboardDisplaySettings,
	type DashboardDisplaySettings,
} from "../../dashboard-settings.js";
import {
	evaluateForecastAccounts,
	recommendForecastAccount,
} from "../../forecast.js";
import { getAuditLogPath, listAuditLogFiles } from "../../audit.js";
import { fetchCodexQuotaSnapshot } from "../../quota-probe.js";
import {
	loadQuotaCache,
	saveQuotaCache,
	type QuotaCacheData,
	type QuotaCacheEntry,
} from "../../quota-cache.js";
import { queuedRefresh } from "../../refresh-queue.js";
import { loadPersistedRuntimeObservabilitySnapshot } from "../../runtime/runtime-observability.js";
import { resolveAccountSelection } from "../../runtime/account-selection.js";
import { persistAccountPoolResults } from "../../runtime/account-pool.js";
import {
	findMatchingAccountIndex,
	getStoragePath,
	inspectStorageHealth,
	loadAccounts,
	saveAccounts,
	withAccountStorageTransaction,
	type AccountMetadataV3,
	type AccountStorageV3,
} from "../../storage.js";
import { startLocalOAuthServer } from "../../auth/server.js";
import { MODEL_FAMILIES } from "../../prompts/codex.js";

type WebCliOptions = {
	host: string;
	port: number;
	open: boolean;
};

type ParsedWebArgs =
	| { ok: true; options: WebCliOptions }
	| { ok: false; message?: string; help?: true };

type LoginOperationStatus = "pending" | "completed" | "failed";

type LoginOperation = {
	id: string;
	status: LoginOperationStatus;
	startedAt: number;
	updatedAt: number;
	message: string;
	oauthUrl?: string;
	accountEmail?: string;
};

function createPendingLoginOperation(
	id: string,
	oauthUrl: string,
	now = Date.now(),
): LoginOperation {
	return {
		id,
		status: "pending",
		startedAt: now,
		updatedAt: now,
		oauthUrl,
		message:
			"OAuth link ready. Continue in the opened tab or use the copy link below.",
	};
}

function findPendingLoginOperation(
	operations: ReadonlyMap<string, LoginOperation>,
): LoginOperation | undefined {
	for (const operation of operations.values()) {
		if (operation.status === "pending") {
			return operation;
		}
	}
	return undefined;
}

type WebActionName = "check" | "forecast" | "report" | "fix" | "doctor";

const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 1456;

function hasUsableAccessToken(
	account: Pick<AccountMetadataV3, "accessToken" | "expiresAt">,
	now: number,
): boolean {
	return (
		typeof account.accessToken === "string" &&
		account.accessToken.trim().length > 0 &&
		typeof account.expiresAt === "number" &&
		account.expiresAt > now
	);
}

function printWebUsage(): void {
	console.log(
		[
			"Usage:",
			"  codex auth web [--host <host>] [--port <port>] [--no-open]",
			"",
			"Options:",
			"  --host        Bind host (default: 127.0.0.1)",
			"  --port        Bind port (default: 1456)",
			"  --no-open     Do not auto-open the dashboard in the browser",
		].join("\n"),
	);
}

function runCliCommand(args: string[]): Promise<{
	exitCode: number;
	stdout: string;
	stderr: string;
}> {
	return new Promise((resolve, reject) => {
		execFile(
			process.execPath,
			[process.argv[1] ?? "", "auth", ...args],
			{
				windowsHide: true,
				maxBuffer: 1024 * 1024 * 8,
			},
			(error, stdout, stderr) => {
				if (!process.argv[1]) {
					reject(new Error("Unable to resolve current CLI entrypoint"));
					return;
				}
				if (
					error &&
					typeof (error as NodeJS.ErrnoException).code !== "number"
				) {
					reject(error);
					return;
				}
				resolve({
					exitCode:
						typeof (error as NodeJS.ErrnoException | null)?.code === "number"
							? Number((error as NodeJS.ErrnoException).code)
							: 0,
					stdout,
					stderr,
				});
			},
		);
	});
}

function getWebActionArgs(action: WebActionName): string[] {
	switch (action) {
		case "check":
			return ["check"];
		case "forecast":
			return ["forecast", "--live", "--explain"];
		case "report":
			return ["report", "--live", "--json"];
		case "fix":
			return ["fix", "--dry-run", "--live"];
		case "doctor":
			return ["doctor", "--fix", "--dry-run"];
	}
}

function parseWebArgs(args: string[]): ParsedWebArgs {
	const options: WebCliOptions = {
		host: DEFAULT_HOST,
		port: DEFAULT_PORT,
		open: true,
	};

	for (let index = 0; index < args.length; index += 1) {
		const arg = args[index];
		if (!arg) {
			continue;
		}
		if (arg === "--help" || arg === "-h") {
			return { ok: false, help: true };
		}
		if (arg === "--no-open") {
			options.open = false;
			continue;
		}
		if (arg === "--host") {
			const value = args[index + 1]?.trim();
			if (!value) {
				return { ok: false, message: "Missing value for --host" };
			}
			options.host = value;
			index += 1;
			continue;
		}
		if (arg.startsWith("--host=")) {
			const value = arg.slice("--host=".length).trim();
			if (!value) {
				return { ok: false, message: "Missing value for --host" };
			}
			options.host = value;
			continue;
		}
		if (arg === "--port") {
			const value = args[index + 1]?.trim();
			if (!value) {
				return { ok: false, message: "Missing value for --port" };
			}
			const parsed = Number.parseInt(value, 10);
			if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
				return {
					ok: false,
					message: "--port must be an integer between 1 and 65535",
				};
			}
			options.port = parsed;
			index += 1;
			continue;
		}
		if (arg.startsWith("--port=")) {
			const value = arg.slice("--port=".length).trim();
			const parsed = Number.parseInt(value, 10);
			if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
				return {
					ok: false,
					message: "--port must be an integer between 1 and 65535",
				};
			}
			options.port = parsed;
			continue;
		}
		return { ok: false, message: `Unknown option: ${arg}` };
	}

	return { ok: true, options };
}

function sendJson(
	response: http.ServerResponse,
	statusCode: number,
	payload: unknown,
): void {
	response.statusCode = statusCode;
	response.setHeader("Content-Type", "application/json; charset=utf-8");
	response.end(JSON.stringify(payload));
}

function sendHtml(response: http.ServerResponse, html: string): void {
	response.statusCode = 200;
	response.setHeader("Content-Type", "text/html; charset=utf-8");
	response.end(html);
}

function notFound(response: http.ServerResponse): void {
	sendJson(response, 404, { error: "Not found" });
}

async function readJsonBody(
	request: http.IncomingMessage,
): Promise<Record<string, unknown>> {
	const chunks: Uint8Array[] = [];
	for await (const chunk of request) {
		chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
	}
	if (chunks.length === 0) {
		return {};
	}
	const raw = Buffer.concat(chunks).toString("utf-8").trim();
	if (!raw) {
		return {};
	}
	const parsed = JSON.parse(raw) as unknown;
	if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
		throw new Error("Request body must be a JSON object");
	}
	return parsed as Record<string, unknown>;
}

function resolveActiveIndex(storage: AccountStorageV3): number {
	const byFamily = storage.activeIndexByFamily?.codex;
	const raw = typeof byFamily === "number" ? byFamily : storage.activeIndex;
	if (!Number.isFinite(raw)) {
		return 0;
	}
	return Math.max(
		0,
		Math.min(Math.floor(raw), Math.max(storage.accounts.length - 1, 0)),
	);
}

function adjustSelectionIndex(
	currentIndex: number | undefined,
	removedIndex: number,
	remainingCount: number,
): number {
	if (remainingCount <= 0) {
		return 0;
	}
	if (typeof currentIndex !== "number" || currentIndex < 0) {
		return 0;
	}
	if (currentIndex < removedIndex) {
		return Math.min(currentIndex, remainingCount - 1);
	}
	if (currentIndex > removedIndex) {
		return currentIndex - 1;
	}
	return Math.min(removedIndex, remainingCount - 1);
}

function resetSelectionAfterDelete(
	storage: AccountStorageV3,
	removedIndex: number,
): void {
	const remainingCount = storage.accounts.length;
	if (remainingCount <= 0) {
		storage.activeIndex = 0;
		storage.activeIndexByFamily = Object.fromEntries(
			MODEL_FAMILIES.map((family) => [family, 0]),
		) as AccountStorageV3["activeIndexByFamily"];
		return;
	}

	const previousActiveIndex = storage.activeIndex;
	const previousByFamily = { ...(storage.activeIndexByFamily ?? {}) };
	storage.activeIndex = adjustSelectionIndex(
		previousActiveIndex,
		removedIndex,
		remainingCount,
	);
	storage.activeIndexByFamily = Object.fromEntries(
		MODEL_FAMILIES.map((family) => [
			family,
			adjustSelectionIndex(
				previousByFamily[family] ?? previousActiveIndex,
				removedIndex,
				remainingCount,
			),
		]),
	) as AccountStorageV3["activeIndexByFamily"];
}

function resolveCachedQuotaEntry(
	cache: QuotaCacheData,
	account: Pick<AccountMetadataV3, "accountId" | "email">,
): QuotaCacheEntry | null {
	if (account.accountId) {
		const byId = cache.byAccountId[account.accountId];
		if (byId) return byId;
	}
	const email = sanitizeEmail(account.email);
	if (email) {
		const byEmail = cache.byEmail[email];
		if (byEmail) return byEmail;
	}
	return null;
}

function getAccountPayloadWithCache(
	storage: AccountStorageV3,
	now: number,
	cache: QuotaCacheData,
) {
	const activeIndex = resolveActiveIndex(storage);
	const forecastResults = evaluateForecastAccounts(
		storage.accounts.map((account, index) => ({
			index,
			account,
			isCurrent: index === activeIndex,
			now,
		})),
	);
	const recommendation = recommendForecastAccount(forecastResults);

	return {
		activeIndex,
		recommendation,
		accounts: storage.accounts.map((account, index) => {
			const cachedQuota = resolveCachedQuotaEntry(cache, account);
			return {
				index,
				label: formatAccountLabel(account, index),
				email: sanitizeEmail(account.email),
				accountId: account.accountId,
				accountLabel: account.accountLabel,
				enabled: account.enabled !== false,
				isCurrent: index === activeIndex,
				addedAt: account.addedAt,
				lastUsed: account.lastUsed,
				expiresAt: account.expiresAt,
				cooldown: formatCooldown(account, now),
				hasUsableAccessToken: hasUsableAccessToken(account, now),
				availability: forecastResults[index]?.availability ?? "ready",
				riskScore: forecastResults[index]?.riskScore ?? 0,
				riskLevel: forecastResults[index]?.riskLevel ?? "low",
				reason: forecastResults[index]?.reasons[0] ?? null,
				cachedQuota: cachedQuota
					? {
							updatedAt: cachedQuota.updatedAt,
							status: cachedQuota.status,
							planType: cachedQuota.planType ?? null,
							model: cachedQuota.model,
							primary: cachedQuota.primary,
							secondary: cachedQuota.secondary,
							history: cachedQuota.history ?? [],
						}
					: null,
			};
		}),
	};
}

async function buildStatePayload(): Promise<Record<string, unknown>> {
	const storage = await loadAccounts();
	const quotaCache = await loadQuotaCache();
	const storagePath = getStoragePath();
	const storageHealth = await inspectStorageHealth();
	const runtime = await loadPersistedRuntimeObservabilitySnapshot();
	const now = Date.now();

	return {
		now,
		storagePath,
		storageHealth: storageHealth.state,
		accountsConfigured: Boolean(storage && storage.accounts.length > 0),
		runtime: runtime
			? {
					responsesRequests: runtime.responsesRequests,
					authRefreshRequests: runtime.authRefreshRequests,
					diagnosticProbeRequests: runtime.diagnosticProbeRequests,
					budgetExhaustions:
						runtime.runtimeMetrics.requestAttemptBudgetExhaustions,
					poolCooldownRemaining:
						typeof runtime.poolExhaustionCooldownUntil === "number" &&
						runtime.poolExhaustionCooldownUntil > now
							? formatWaitTime(runtime.poolExhaustionCooldownUntil - now)
							: null,
					serverCooldownRemaining:
						typeof runtime.serverBurstCooldownUntil === "number" &&
						runtime.serverBurstCooldownUntil > now
							? formatWaitTime(runtime.serverBurstCooldownUntil - now)
							: null,
				}
			: null,
		...(storage && storage.accounts.length > 0
			? getAccountPayloadWithCache(storage, now, quotaCache)
			: { activeIndex: 0, recommendation: null, accounts: [] }),
	};
}

async function persistQuotaSnapshotForAccount(
	account: Pick<AccountMetadataV3, "accountId" | "email">,
	snapshot: Awaited<ReturnType<typeof fetchCodexQuotaSnapshot>>,
): Promise<void> {
	const cache = await loadQuotaCache();
	const entry: QuotaCacheEntry = {
		updatedAt: Date.now(),
		status: snapshot.status,
		model: snapshot.model,
		planType: snapshot.planType,
		primary: snapshot.primary,
		secondary: snapshot.secondary,
		history: [],
	};
	const emailKey = sanitizeEmail(account.email);
	const previous =
		(account.accountId ? cache.byAccountId[account.accountId] : null) ??
		(emailKey ? cache.byEmail[emailKey] : null);
	entry.history = [
		...(previous?.history ?? []).slice(-23),
		{
			timestamp: entry.updatedAt,
			primaryUsedPercent: snapshot.primary.usedPercent,
			secondaryUsedPercent: snapshot.secondary.usedPercent,
		},
	];
	if (account.accountId) {
		cache.byAccountId[account.accountId] = entry;
	}
	if (emailKey) {
		cache.byEmail[emailKey] = entry;
	}
	await saveQuotaCache(cache);
}

async function loadRecentActivityEntries(
	limit = 50,
): Promise<Array<Record<string, unknown>>> {
	const files = listAuditLogFiles();
	const entries: Array<Record<string, unknown>> = [];
	for (const file of files.reverse()) {
		try {
			const content = await readFile(file, "utf8");
			const lines = content.split(/\r?\n/).filter(Boolean).reverse();
			for (const line of lines) {
				try {
					const parsed = JSON.parse(line) as unknown;
					if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
						entries.push(parsed as Record<string, unknown>);
						if (entries.length >= limit) {
							return entries;
						}
					}
				} catch {
					// Ignore malformed audit lines.
				}
			}
		} catch {
			// Ignore unreadable audit files.
		}
	}
	return entries;
}

async function switchAccount(index: number): Promise<void> {
	const storage = await loadAccounts();
	if (!storage || !storage.accounts[index]) {
		throw new Error("Account not found");
	}
	const account = storage.accounts[index];
	if (!account) {
		throw new Error("Account not found");
	}
	account.enabled = true;
	storage.activeIndex = index;
	storage.activeIndexByFamily = { codex: index };
	account.lastUsed = Date.now();
	account.lastSwitchReason = "rotation";
	await saveAccounts(storage);
	await setCodexCliActiveSelection({
		accountId: account.accountId,
		email: account.email,
		accessToken: account.accessToken,
		refreshToken: account.refreshToken,
		expiresAt: account.expiresAt,
	});
}

async function toggleAccount(index: number): Promise<boolean> {
	let enabled = false;
	await withAccountStorageTransaction(async (current, persist) => {
		if (!current || !current.accounts[index]) {
			throw new Error("Account not found");
		}
		const next = structuredClone(current);
		const account = next.accounts[index];
		if (!account) {
			throw new Error("Account not found");
		}
		account.enabled = account.enabled === false;
		enabled = account.enabled !== false;
		await persist(next);
	});
	return enabled;
}

async function deleteAccount(index: number): Promise<void> {
	await withAccountStorageTransaction(async (current, persist) => {
		if (!current || !current.accounts[index]) {
			throw new Error("Account not found");
		}
		const next = structuredClone(current);
		next.accounts.splice(index, 1);
		resetSelectionAfterDelete(next, index);
		await persist(next);
	});
}

async function persistNewLogin(
	tokens: Extract<
		Awaited<ReturnType<typeof exchangeAuthorizationCode>>,
		{ type: "success" }
	>,
): Promise<void> {
	const resolved = resolveAccountSelection(tokens, {
		envAccountId: process.env.CODEX_AUTH_ACCOUNT_ID,
		logInfo: () => undefined,
		getAccountIdCandidates,
		selectBestAccountCandidate,
	});

	await persistAccountPoolResults({
		results: [resolved],
		modelFamilies: MODEL_FAMILIES,
		withAccountStorageTransaction,
		findMatchingAccountIndex,
		extractAccountId,
		extractAccountEmail,
		sanitizeEmail,
	});

	const storage = await loadAccounts();
	if (!storage) {
		return;
	}
	const matchedIndex = findMatchingAccountIndex(
		storage.accounts,
		{
			accountId:
				resolved.accountIdOverride ?? extractAccountId(resolved.access),
			email: extractAccountEmail(resolved.access, resolved.idToken),
			refreshToken: resolved.refresh,
		},
		{
			allowUniqueAccountIdFallbackWithoutEmail: true,
		},
	);
	if (matchedIndex !== undefined) {
		storage.activeIndex = matchedIndex;
		storage.activeIndexByFamily = { codex: matchedIndex };
		const matched = storage.accounts[matchedIndex];
		if (matched) {
			matched.enabled = true;
			matched.lastUsed = Date.now();
			matched.lastSwitchReason = "initial";
		}
		await saveAccounts(storage);
	}

	await setCodexCliActiveSelection({
		accountId: resolved.accountIdOverride ?? extractAccountId(resolved.access),
		email: extractAccountEmail(resolved.access, resolved.idToken),
		accessToken: resolved.access,
		refreshToken: resolved.refresh,
		expiresAt: resolved.expires,
		...(resolved.idToken ? { idToken: resolved.idToken } : {}),
	});
}

function renderPage(): string {
	return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Codex Multi-Auth Dashboard</title>
  <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@300;400;500;600;700&family=Inter:wght@300;400;500;600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet" />
  <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap" rel="stylesheet" />
  <style>
    * { box-sizing: border-box; }
    html, body { margin: 0; min-height: 100%; }
    body { background-color: #0d0e13; font-family: 'Inter', sans-serif; color: #e3e1e9; line-height: 1.45; }
    .glass-panel { background: rgba(56,57,63,0.4); backdrop-filter: blur(20px); border: 1px solid rgba(58,73,75,0.15); }
    .neon-glow-cyan { box-shadow: 0 0 10px rgba(0,242,255,0.3); }
    .material-symbols-outlined { font-variation-settings: 'FILL' 0, 'wght' 400, 'GRAD' 0, 'opsz' 24; }
    .stacked { display:flex; height:14px; border-radius:9999px; overflow:hidden; border:1px solid rgba(58,73,75,0.2); background:#0d0e13; }
    .stacked-used { background:linear-gradient(90deg, rgba(255,107,107,.9), rgba(255,82,82,.95)); }
    .stacked-left { background:linear-gradient(90deg, rgba(0,242,255,.85), rgba(116,245,255,.95)); }
    .sparkline { width:100%; height:28px; display:block; margin-top:8px; }
    .hidden { display: none !important; }
    .dark { display: flex; min-height: 100vh; overflow: hidden; }
    body.sidebar-collapsed aside { width: 5.5rem; padding-left: .9rem; padding-right: .9rem; }
    body.sidebar-collapsed .brand-stack,
    body.sidebar-collapsed .sidebar-text,
    body.sidebar-collapsed .system-quota-block,
    body.sidebar-collapsed #add-account-sidebar .sidebar-text { display: none; }
    body.sidebar-collapsed aside nav button { justify-content: center; padding-left: 0; padding-right: 0; }
    body.sidebar-collapsed aside nav .material-symbols-outlined { margin: 0; }
    aside { display:flex; flex-direction:column; height:100vh; width:17rem; padding:1.75rem 1.5rem; border-right:1px solid rgba(58,73,75,.15); background:#0d0e13; box-shadow:0 24px 48px rgba(0,0,0,.4); flex-shrink:0; }
    aside nav { flex:1; display:grid; gap:.4rem; }
    aside nav button, header nav button { appearance:none; background:none; border:0; cursor:pointer; }
    main { flex:1; display:flex; flex-direction:column; height:100vh; overflow:hidden; }
    header { display:flex; justify-content:space-between; align-items:center; width:100%; padding:1rem 2rem; min-height:4.5rem; background:rgba(30,31,37,.82); backdrop-filter:blur(16px); border-bottom:1px solid rgba(58,73,75,.15); flex-shrink:0; gap:1rem; flex-wrap:wrap; }
    header > div { display:flex; align-items:center; gap:2rem; }
    header nav { display:flex; align-items:center; gap:1.5rem; }
    header nav button { padding:0 0 .3rem; }
    main > div.flex-1 { flex:1; overflow-y:auto; padding:2rem; }
    [data-panel="dashboard"] > .grid:first-child { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:1rem; margin-bottom:2rem; }
    [data-panel="dashboard"] > .grid:last-child { display:grid; grid-template-columns:minmax(0,2fr) minmax(340px,1fr); gap:2rem; }
    .lg\:col-span-8, .lg\:col-span-4 { display:flex; flex-direction:column; gap:1.5rem; }
    .lg\:col-span-8 { min-width:0; }
    .lg\:col-span-4 { min-width:320px; }
    .grid { display:grid; gap:1.5rem; }
    .grid.grid-cols-1.md\:grid-cols-2, .grid.grid-cols-1.md\:grid-cols-3 { grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); }
    .space-y-6 > * + *, .space-y-4 > * + *, .space-y-3 > * + * { margin-top:1rem; }
    .flex { display:flex; }
    .items-center { align-items:center; }
    .items-start { align-items:flex-start; }
    .items-end { align-items:flex-end; }
    .justify-between { justify-content:space-between; }
    .justify-end { justify-content:flex-end; }
    .flex-col { flex-direction:column; }
    .flex-wrap { flex-wrap:wrap; }
    .gap-1 { gap:.25rem; }
    .gap-2 { gap:.5rem; }
    .gap-3 { gap:.75rem; }
    .gap-4 { gap:1rem; }
    .gap-6 { gap:1.5rem; }
    .gap-8 { gap:2rem; }
    .p-6 { padding:1.5rem; }
    .p-5 { padding:1.25rem; }
    .p-4 { padding:1rem; }
    .px-4 { padding-left:1rem; padding-right:1rem; }
    .px-3 { padding-left:.75rem; padding-right:.75rem; }
    .px-6 { padding-left:1.5rem; padding-right:1.5rem; }
    .py-3 { padding-top:.75rem; padding-bottom:.75rem; }
    .py-2 { padding-top:.5rem; padding-bottom:.5rem; }
    .py-1\.5 { padding-top:.375rem; padding-bottom:.375rem; }
    .rounded-lg { border-radius:.75rem; }
    .rounded-xl { border-radius:1rem; }
    .rounded-2xl { border-radius:1.25rem; }
    .rounded { border-radius:.5rem; }
    .rounded-r-lg { border-radius:0 .75rem .75rem 0; }
    .rounded-full { border-radius:999px; }
    .w-full { width:100%; }
    .w-64 { width:16rem; }
    .w-14 { width:3.5rem; } .h-14 { height:3.5rem; }
    .w-8 { width:2rem; } .h-8 { height:2rem; }
    .w-2\.5 { width:.625rem; } .h-2\.5 { height:.625rem; }
    .min-h-\[40px\] { min-height:40px; }
    .min-h-\[180px\] { min-height:180px; }
    .min-h-\[400px\] { min-height:400px; }
    .max-h-\[350px\] { max-height:350px; }
    .max-w-3xl { max-width:48rem; }
    .max-w-xl { max-width:36rem; }
    .mx-auto { margin-left:auto; margin-right:auto; }
    .mt-10 { margin-top:2.5rem; }
    .mt-6 { margin-top:1.5rem; }
    .mt-4 { margin-top:1rem; }
    .mt-3 { margin-top:.75rem; }
    .mb-10 { margin-bottom:2.5rem; }
    .mb-4 { margin-bottom:1rem; }
    .mb-3 { margin-bottom:.75rem; }
    .mb-2 { margin-bottom:.5rem; }
    .mb-1 { margin-bottom:.25rem; }
    .text-left { text-align:left; }
    .text-right { text-align:right; }
    .text-xs { font-size:.75rem; }
    .text-sm { font-size:.875rem; }
    .text-xl { font-size:1.25rem; }
    .text-2xl { font-size:1.5rem; }
    .text-3xl { font-size:1.875rem; }
    .font-bold { font-weight:700; }
    .font-medium { font-weight:500; }
    .font-black { font-weight:900; }
    .font-headline { font-family:'Space Grotesk', sans-serif; }
    .font-mono { font-family:'JetBrains Mono', monospace; }
    .uppercase { text-transform:uppercase; }
    .tracking-tight { letter-spacing:-.02em; }
    .overflow-hidden { overflow:hidden; }
    .overflow-auto { overflow:auto; }
    .overflow-y-auto { overflow-y:auto; }
    .whitespace-pre-wrap { white-space:pre-wrap; }
    .border { border:1px solid rgba(58,73,75,.25); }
    .border-b { border-bottom:1px solid rgba(58,73,75,.2); }
    .border-l-2 { border-left:2px solid currentColor; }
    .border-outline-variant\/20 { border-color:rgba(58,73,75,.2); }
    .shadow-2xl { box-shadow:0 24px 48px rgba(0,0,0,.35); }
    .fixed { position:fixed; }
    .absolute { position:absolute; }
    .relative { position:relative; }
    .inset-0 { inset:0; }
    .inset-y-0 { top:0; bottom:0; }
    .right-0 { right:0; } .right-5 { right:1.25rem; } .right-8 { right:2rem; }
    .top-5 { top:1.25rem; } .top-0 { top:0; } .left-0 { left:0; }
    .bottom-8 { bottom:2rem; }
    .z-10 { z-index:10; } .z-50 { z-index:50; }
    .bg-\[\#0d0e13\] { background:#0d0e13; }
    .bg-surface-container-high, .bg-surface-container-highest, .bg-surface-container-low, .bg-surface-container, .bg-surface-variant { background:#292a2f; }
    .bg-surface-container-highest, .bg-surface-variant { background:#34343a; }
    .bg-surface-container-low { background:#1a1b21; }
    .bg-surface-container { background:#1e1f25; }
    .bg-primary-container { background:#00f2ff; }
    .text-primary-container { color:#00f2ff; }
    .text-secondary { color:#dcb8ff; }
    .text-tertiary-container { color:#fed83a; }
    .text-error { color:#ff6b6b; }
    .text-on-surface-variant, .text-outline, .text-slate-400, .text-slate-500, .text-slate-200, .text-slate-300 { color:#b9cacb; }
    .text-on-surface, .text-\[\#e1fdff\] { color:#e3e1e9; }
    .text-\[\#00363a\] { color:#00363a; }
    .hover\:underline:hover { text-decoration:underline; }
    .transition-all, .transition-colors, .transition-opacity { transition:all .2s ease; }
    button, input, select, label { font:inherit; }
    button { cursor:pointer; }
    input, select { border:1px solid rgba(58,73,75,.25); color:#e3e1e9; }
    pre { margin:0; }
    table { border-collapse:collapse; }
    th, td { padding-right:1rem; vertical-align:top; }
    .mobile-hide { display:block; }
    header button, aside button, #accounts button, #accounts-panel button, #settings-editor label, #settings-editor input, #settings-editor select { line-height: 1.35; }
    #accounts article, #accounts-panel article { display:grid; gap:12px; }
    #accounts .font-mono, #accounts-panel .font-mono, #runtime-stats .text-[10px], #quota-status, #quota-history-status, #security-surface, #security-ops, #settings-runtime, #settings-env { line-height: 1.5; }
    #settings-editor { display:grid; gap:14px; }
    #settings-editor label { padding:10px 12px; border:1px solid rgba(58,73,75,0.15); border-radius:12px; background:rgba(56,57,63,0.28); }
    #settings-editor input, #settings-editor select { padding:8px 10px; }
    #activity-log > div { margin-bottom:10px; }
    .sidebar-link, .topnav-link { letter-spacing: 0.08em; }
    .compact-label { letter-spacing: 0.08em; line-height: 1.4; }
    .metric-title { line-height: 1.35; }
    .account-actions { gap:8px; }
    .account-header { gap:14px; }
    .brand-stack { display:grid; gap:.15rem; }
    .nav-icon-text { display:flex; align-items:center; gap:.8rem; }
    .sidebar-top { display:flex; align-items:center; justify-content:space-between; gap:.75rem; }
    .sidebar-collapse-btn { width:2.25rem; height:2.25rem; display:flex; align-items:center; justify-content:center; border-radius:.75rem; background:#1e1f25; color:#b9cacb; border:1px solid rgba(58,73,75,.2); }
    .stat-card { min-height: 168px; display:flex; flex-direction:column; justify-content:space-between; }
    .micro-stat-card { min-height: 132px; padding: 1rem; }
    .micro-stat-value { font-family:'Space Grotesk', sans-serif; font-size:1.15rem; font-weight:700; color:#e1fdff; line-height:1.3; word-break:break-word; }
    .micro-stat-copy { font-size:.85rem; line-height:1.55; color:#d8e1e2; }
    .stat-top { display:flex; justify-content:space-between; align-items:flex-start; gap:1rem; margin-bottom:1rem; }
    .stat-kicker { font-size:.72rem; text-transform:uppercase; letter-spacing:.12em; color:#b9cacb; margin-bottom:.35rem; line-height:1.45; }
    .stat-value { font-family:'Space Grotesk', sans-serif; font-size:1.9rem; font-weight:700; color:#e1fdff; line-height:1.15; word-break:break-word; }
    .muted-strong { color:#c8d6d7; }
    .panel-accent-cyan { box-shadow: inset 0 1px 0 rgba(0,242,255,.06), 0 12px 30px rgba(0,0,0,.2); }
    .panel-accent-purple { box-shadow: inset 0 1px 0 rgba(220,184,255,.06), 0 12px 30px rgba(0,0,0,.2); }
    .panel-accent-gold { box-shadow: inset 0 1px 0 rgba(254,216,58,.06), 0 12px 30px rgba(0,0,0,.2); }
    .analytics-header { display:flex; justify-content:space-between; align-items:flex-start; gap:1rem; margin-bottom:1rem; }
    .sticky-toolbar { position: sticky; top: 0; z-index: 5; padding-bottom: .9rem; background: linear-gradient(180deg, rgba(13,14,19,.96), rgba(13,14,19,.72), transparent); backdrop-filter: blur(6px); }
    .analytics-header h2, .section-title { margin:0; line-height:1.2; }
    .section-subtitle { color:#b9cacb; font-size:.82rem; line-height:1.55; margin-top:.35rem; }
    .header-status-strip { width:100%; display:flex; align-items:stretch; gap:.75rem; flex-wrap:wrap; }
    .header-status-chip { display:grid; gap:.2rem; min-width:12rem; max-width:20rem; padding:.7rem .9rem; border-radius:.9rem; background:rgba(18,19,24,.45); border:1px solid rgba(58,73,75,.2); }
    .header-status-chip.actionable { text-align:left; }
    .header-status-label { font-size:.68rem; color:#a7b7b8; text-transform:uppercase; letter-spacing:.08em; }
    .header-status-value { font-size:.84rem; color:#eef4f4; line-height:1.45; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
    .header-status-chip.actionable .header-status-value { color:#dcb8ff; }
    .header-login-stack { display:grid; gap:.35rem; min-width:14rem; }
    .account-stack { display:grid; gap:1rem; }
    .account-table-wrap { border:1px solid rgba(58,73,75,.2); border-radius:1rem; overflow:hidden; }
    .account-table-wrap table { width:100%; }
    .account-table-wrap thead { background:rgba(18,19,24,.7); }
    .account-table-wrap th { font-size:.72rem; text-transform:uppercase; letter-spacing:.1em; color:#b9cacb; padding:1rem; }
    .account-table-wrap td { padding:1rem; border-top:1px solid rgba(58,73,75,.16); line-height:1.55; }
    .settings-grid { display:grid; gap:1rem; }
    .settings-actions { display:flex; flex-wrap:wrap; gap:.75rem; margin-top:1.5rem; }
    .settings-section-title { margin:0 0 .75rem; font-size:1.25rem; line-height:1.2; }
    .timeline-entry { display:grid; gap:.45rem; }
    .mobile-topbar { display:none; }
    .mobile-only-action { display:none; }
    .rank-badge { min-width:2rem; height:2rem; border-radius:999px; display:inline-flex; align-items:center; justify-content:center; font-size:.78rem; font-weight:700; }
    .rank-top { background:rgba(0,242,255,.16); color:#00f2ff; border:1px solid rgba(0,242,255,.25); }
    .rank-mid { background:rgba(220,184,255,.14); color:#dcb8ff; border:1px solid rgba(220,184,255,.2); }
    .rank-low { background:rgba(254,216,58,.12); color:#fed83a; border:1px solid rgba(254,216,58,.18); }
    .shortcut-hint { font-size:.7rem; color:#b9cacb; letter-spacing:.08em; text-transform:uppercase; }
    .chart-shell { display:grid; gap:.75rem; }
    .quota-gallery-header { display:flex; justify-content:space-between; align-items:center; gap:1rem; margin-bottom:1rem; }
    .quota-summary-strip { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:.75rem; margin-bottom:1rem; }
    .quota-summary-card { display:grid; gap:.22rem; padding:.8rem .9rem; border-radius:.9rem; border:1px solid rgba(58,73,75,.18); background:rgba(18,19,24,.32); }
    .quota-summary-label { font-size:.68rem; color:#a7b7b8; text-transform:uppercase; letter-spacing:.08em; }
    .quota-summary-value { font-size:.88rem; color:#eef4f4; line-height:1.4; }
    .quota-gallery-actions { display:flex; align-items:center; gap:.75rem; flex-wrap:wrap; }
    .quota-updated-meta { font-size:.72rem; color:#a7b7b8; }
    .quota-status-badge { display:inline-flex; align-items:center; justify-content:center; padding:.2rem .55rem; border-radius:999px; font-size:.68rem; font-weight:700; text-transform:uppercase; letter-spacing:.08em; }
    .quota-status-fresh { background:rgba(88,201,143,.14); color:#98f0bf; }
    .quota-status-stale { background:rgba(254,216,58,.14); color:#ffe17b; }
    .quota-status-critical { background:rgba(210,120,97,.16); color:#ffb29f; }
    .segmented { display:inline-flex; align-items:center; gap:.25rem; padding:.25rem; border:1px solid rgba(58,73,75,.25); border-radius:999px; background:rgba(18,19,24,.5); }
    .segmented button { border-radius:999px; padding:.55rem 1rem; color:#b9cacb; background:transparent; }
    .segmented button.active { background:#d0ccc7; color:#2a2520; font-weight:700; }
    .quota-gallery { display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:1rem; }
    .quota-hero-card { border:1px solid rgba(255,255,255,.08); border-radius:1.1rem; padding:1rem 1.05rem; background:linear-gradient(180deg, rgba(82,80,86,.65), rgba(38,35,33,.7)); box-shadow: inset 0 1px 0 rgba(255,255,255,.04); display:grid; gap:.8rem; }
    .quota-hero-card.loading { border-color: rgba(0,242,255,.38); box-shadow: inset 0 1px 0 rgba(255,255,255,.04), 0 0 0 1px rgba(0,242,255,.12); }
    .quota-hero-card.critical { border-color: rgba(210,120,97,.38); box-shadow: inset 0 1px 0 rgba(255,255,255,.04), 0 0 0 1px rgba(210,120,97,.12); background:linear-gradient(180deg, rgba(92,66,64,.72), rgba(45,32,31,.82)); }
    .quota-hero-head { display:grid; gap:.65rem; }
    .quota-hero-title { display:flex; align-items:center; gap:.7rem; min-width:0; }
    .quota-hero-title h3 { flex:1; min-width:0; overflow-wrap:anywhere; }
    .quota-hero-actions { display:flex; align-items:center; gap:.5rem; flex-wrap:wrap; }
    .quota-refresh-btn { display:inline-flex; align-items:center; justify-content:center; align-self:flex-start; min-width: 7.5rem; padding:.38rem .72rem; border-radius:.75rem; background:#292a2f; color:#d8e1e2; font-size:.68rem; font-weight:700; text-transform:uppercase; letter-spacing:.08em; white-space:nowrap; border:1px solid rgba(58,73,75,.25); }
    .quota-refresh-btn:disabled { opacity:.72; cursor:progress; }
    .quota-hero-card.loading .quota-refresh-btn { background:rgba(0,242,255,.12); color:#93f6ff; border-color:rgba(0,242,255,.35); opacity:1; }
    .quota-refresh-icon { display:inline-flex; align-items:center; justify-content:center; margin-right:.38rem; font-size:.78rem; line-height:1; }
    .quota-set-current-btn { display:inline-flex; align-items:center; justify-content:center; align-self:flex-start; padding:.38rem .72rem; border-radius:.75rem; background:#e1fdff; color:#00363a; font-size:.68rem; font-weight:700; text-transform:uppercase; letter-spacing:.08em; white-space:nowrap; border:1px solid rgba(225,253,255,.18); }
    .quota-bulk-refresh-btn:disabled { opacity:.72; cursor:progress; }
    .quota-pill { display:inline-flex; align-items:center; justify-content:center; padding:.45rem .85rem; border-radius:999px; background:#2c2cab; color:#cfd2ff; font-weight:600; font-size:.85rem; }
    .quota-hero-card h3 { margin:0; font-size:1rem; line-height:1.35; color:#f1efec; }
    .quota-plan-line { display:flex; align-items:center; justify-content:space-between; gap:.75rem; flex-wrap:wrap; }
    .quota-plan { color:#a7a09a; font-size:.82rem; }
    .quota-plan strong { color:#f1efec; font-weight:700; margin-left:.35rem; }
    .quota-current-badge { display:inline-flex; align-items:center; justify-content:center; padding:.2rem .55rem; border-radius:999px; background:rgba(0,242,255,.14); color:#93f6ff; font-size:.68rem; font-weight:700; text-transform:uppercase; letter-spacing:.08em; }
    .quota-row { display:grid; gap:.35rem; }
    .quota-row-head { display:grid; grid-template-columns:minmax(0,1fr) auto; align-items:center; gap:.75rem; font-size:.88rem; color:#f1efec; }
    .quota-row-label { min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
    .quota-row-meta { display:flex; align-items:center; gap:.65rem; color:#d3cbc4; font-weight:600; white-space:nowrap; }
    .quota-track { width:100%; height:.78rem; border-radius:999px; overflow:hidden; background:#221f1c; }
    .quota-fill { height:100%; background:#58c98f; }
    .quota-fill.warn { background:#d27861; }
    .quota-gallery-empty { padding:1rem 1.1rem; border:1px dashed rgba(255,255,255,.12); border-radius:1rem; color:#b9cacb; background:rgba(18,19,24,.35); }
    .chart-legend { display:flex; flex-wrap:wrap; gap:1rem; font-size:.72rem; text-transform:uppercase; letter-spacing:.1em; color:#b9cacb; }
    .chart-dot { width:.65rem; height:.65rem; border-radius:999px; display:inline-block; margin-right:.45rem; }
    .skeleton { position:relative; overflow:hidden; background:rgba(58,73,75,.24); border-radius:.75rem; }
    .skeleton::after { content:''; position:absolute; inset:0; transform:translateX(-100%); background:linear-gradient(90deg, transparent, rgba(255,255,255,.06), transparent); animation:sweep 1.4s infinite; }
    .skeleton-line { height:.85rem; }
    .skeleton-block { height:5rem; }
    .empty-state { padding:1rem 1.1rem; border:1px dashed rgba(58,73,75,.28); border-radius:1rem; color:#b9cacb; line-height:1.6; background:rgba(18,19,24,.35); }
    @keyframes sweep { to { transform:translateX(100%); } }
    @media (max-width: 1024px) {
      aside { display:none; }
      .mobile-topbar { display:flex; align-items:center; justify-content:space-between; gap:1rem; margin-bottom:1rem; }
      .desktop-only-action { display:none !important; }
      .mobile-only-action { display:flex !important; }
      [data-panel="dashboard"] > .grid:first-child, [data-panel="dashboard"] > .grid:last-child { grid-template-columns:1fr; }
      .lg\:col-span-4 { min-width:0; }
      header { padding:1rem 1.25rem; flex-wrap:wrap; }
      main > div.flex-1 { padding:1.25rem; }
      header nav { flex-wrap:wrap; gap:.75rem; }
    }
    @media (max-width: 720px) {
      header { padding: .9rem 1rem; }
      header > div { gap: .9rem; width: 100%; justify-content: space-between; }
      header nav { gap: .55rem; overflow-x: auto; white-space: nowrap; width: 100%; padding-bottom: .15rem; }
      [data-panel="dashboard"] > .grid:first-child { gap: 1rem; margin-bottom: 1.5rem; }
      [data-panel="dashboard"] > .grid:last-child { gap: 1.25rem; }
      .analytics-header { flex-direction: column; align-items: stretch; }
      .sticky-toolbar { position: static; padding-bottom: 0; background: none; backdrop-filter: none; }
      .quota-gallery-header { flex-direction:column; align-items:stretch; }
      .settings-actions, .account-actions { gap: .55rem; }
      .stat-value { font-size: 1.55rem; }
      .section-subtitle { font-size: .78rem; }
      #toast-root { left: 1rem; right: 1rem; top: 1rem; }
    }
  </style>
</head>
<body class="dark flex min-h-screen overflow-hidden bg-[#0d0e13] text-on-surface font-body">
  <aside class="hidden md:flex flex-col h-screen w-64 border-r border-[#3a494b]/15 bg-[#0d0e13] px-6 py-6 shadow-2xl shadow-black/40 shrink-0">
    <div class="sidebar-top mb-10">
      <div class="flex items-center gap-3">
        <div class="w-8 h-8 bg-gradient-to-br from-[#e1fdff] to-[#00f2ff] rounded flex items-center justify-center">
          <span class="material-symbols-outlined text-[#00363a] text-lg">terminal</span>
        </div>
        <div class="brand-stack">
          <h1 class="text-xl font-headline font-bold tracking-tight text-[#e1fdff]">KINETIC LAB</h1>
          <p class="text-[10px] uppercase tracking-[0.2em] text-[#00F2FF]">Terminal Admin</p>
        </div>
      </div>
      <button id="sidebar-toggle" class="sidebar-collapse-btn" title="Toggle sidebar"><span class="material-symbols-outlined">left_panel_close</span></button>
    </div>
    <nav class="flex-1 space-y-1 font-headline text-sm tracking-tight">
      <button data-section="dashboard" class="sidebar-link text-[#00F2FF] bg-[#1e1f25] border-l-2 border-[#00F2FF] flex items-center gap-3 px-4 py-3 rounded-r-lg w-full text-left">
        <span class="material-symbols-outlined">dashboard</span><span class="sidebar-text">Dashboard</span>
      </button>
      <button data-section="accounts" class="sidebar-link text-slate-500 hover:text-[#e1fdff] hover:bg-[#34343a] flex items-center gap-3 px-4 py-3 rounded-lg transition-all w-full text-left"><span class="material-symbols-outlined">supervisor_account</span><span class="sidebar-text">Accounts</span></button>
      <button data-section="quotas" class="sidebar-link text-slate-500 hover:text-[#e1fdff] hover:bg-[#34343a] flex items-center gap-3 px-4 py-3 rounded-lg transition-all w-full text-left"><span class="material-symbols-outlined">leaderboard</span><span class="sidebar-text">Quotas</span></button>
      <button data-section="security" class="sidebar-link text-slate-500 hover:text-[#e1fdff] hover:bg-[#34343a] flex items-center gap-3 px-4 py-3 rounded-lg transition-all w-full text-left"><span class="material-symbols-outlined">security</span><span class="sidebar-text">Security</span></button>
      <button data-section="settings" class="sidebar-link text-slate-500 hover:text-[#e1fdff] hover:bg-[#34343a] flex items-center gap-3 px-4 py-3 rounded-lg transition-all w-full text-left"><span class="material-symbols-outlined">settings</span><span class="sidebar-text">Settings</span></button>
    </nav>
    <div class="mt-auto space-y-6">
      <div class="space-y-3 system-quota-block">
        <p class="text-[10px] uppercase tracking-widest text-outline">System Quotas</p>
        <div class="space-y-3" id="sidebar-runtime-bars"></div>
      </div>
    </div>
  </aside>
  <main class="flex-1 flex flex-col h-screen overflow-hidden">
    <header class="flex justify-between items-center w-full px-8 h-16 bg-[#1e1f25]/80 backdrop-blur-xl border-b border-[#3a494b]/15 shrink-0 z-10">
      <div class="flex items-center gap-8">
        <span class="font-black text-[#00F2FF] font-headline tracking-[0.2em] text-xs">AUTH_CORE_v2.0</span>
        <nav class="hidden md:flex items-center gap-6">
          <button data-section="dashboard" class="topnav-link font-headline uppercase tracking-widest text-xs text-[#00F2FF] border-b border-[#00F2FF] pb-1">Dashboard</button>
          <button data-section="accounts" class="topnav-link font-headline uppercase tracking-widest text-xs text-slate-400 hover:text-[#e1fdff]">Accounts</button>
          <button data-section="quotas" class="topnav-link font-headline uppercase tracking-widest text-xs text-slate-400 hover:text-[#e1fdff]">Quotas</button>
          <button data-section="security" class="topnav-link font-headline uppercase tracking-widest text-xs text-slate-400 hover:text-[#e1fdff]">Security</button>
          <button data-section="settings" class="topnav-link font-headline uppercase tracking-widest text-xs text-slate-400 hover:text-[#e1fdff]">Settings</button>
        </nav>
      </div>
      <div class="flex items-center gap-3">
        <button id="refresh" class="px-4 py-2 rounded-lg bg-surface-container-high text-slate-200 text-xs uppercase tracking-widest font-headline">Refresh</button>
        <button id="add-account" class="desktop-only-action px-4 py-2 rounded-lg bg-primary-container text-[#00363a] text-xs uppercase tracking-widest font-headline font-bold">Add Account</button>
      </div>
      <div class="header-status-strip">
        <div class="header-status-chip">
          <span class="header-status-label">Storage</span>
          <span id="storage-path" class="header-status-value">Loading...</span>
        </div>
        <button id="switch-recommended" class="header-status-chip actionable" disabled>
          <span class="header-status-label">Recommendation</span>
          <span id="recommendation" class="header-status-value">Loading...</span>
        </button>
        <div class="header-status-chip header-login-stack">
          <div class="flex items-center justify-between gap-2">
            <span class="header-status-label">Login</span>
            <span class="text-[10px] font-mono text-tertiary-container" id="login-phase-chip">Idle</span>
          </div>
          <span id="login-status" class="header-status-value">Idle</span>
          <div id="login-link-wrap" class="hidden items-center gap-2">
            <a id="login-link" href="#" target="_blank" rel="noopener noreferrer" class="text-xs text-primary-container hover:underline">Open login page</a>
            <button id="copy-login-link" class="px-3 py-1.5 rounded bg-surface-container-high text-xs uppercase tracking-widest">Copy link</button>
          </div>
        </div>
      </div>
    </header>
    <div class="flex-1 overflow-y-auto p-8">
      <div class="mobile-topbar glass-panel rounded-xl p-4">
        <div>
          <h2 class="section-title text-xl font-headline font-bold tracking-tight text-[#e1fdff]">Codex Dashboard</h2>
          <p class="section-subtitle">Quick actions and account controls for smaller screens.</p>
        </div>
      </div>
      <section data-panel="dashboard" class="content-panel">
      <div class="glass-panel rounded-xl p-6 mb-8">
        <div class="quota-gallery-header">
          <div>
            <h2 class="section-title text-xl font-headline font-bold tracking-tight text-[#e1fdff]">Codex Quota <span id="quota-gallery-count" class="text-sm text-on-surface-variant"></span></h2>
            <p class="section-subtitle">Quick scan of account quota health with simple cards. <span id="quota-timezone-note"></span></p>
          </div>
          <div class="quota-gallery-actions">
            <div class="segmented">
              <button id="quota-mode-paged">Paged</button>
              <button id="quota-mode-all" class="active">Show all</button>
            </div>
            <div class="segmented">
              <button id="quota-filter-all" class="active">All quotas</button>
              <button id="quota-filter-low">Low quota only</button>
            </div>
            <span id="quota-refresh-countdown" class="text-xs text-on-surface-variant"></span>
            <button id="refresh-visible-quotas" class="quota-bulk-refresh-btn px-4 py-2 rounded-lg bg-surface-container-high text-slate-200 text-sm font-medium">Refresh stale quotas</button>
          </div>
        </div>
        <div id="quota-summary-strip" class="quota-summary-strip"></div>
        <div id="quota-gallery" class="quota-gallery"></div>
      </div>
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-8">
        <div class="lg:col-span-8 flex flex-col space-y-6">
          <div class="analytics-header sticky-toolbar">
            <div>
              <h2 class="section-title text-xl font-headline font-bold tracking-tight text-[#e1fdff]">Run Actions</h2>
              <p class="section-subtitle">Execute diagnostic pulses across core auth clusters</p>
              <p class="shortcut-hint mt-3">Shortcuts: <code>g d</code> dashboard, <code>g a</code> accounts, <code>l</code> add account, <code>r</code> refresh</p>
            </div>
            <div class="flex bg-surface-container-low p-1 rounded-lg gap-1 border border-outline-variant/10">
              <button class="px-4 py-1.5 text-[10px] font-bold uppercase tracking-widest bg-primary-container text-[#00363a] rounded" onclick="runAction('check')">Auth Check</button>
              <button class="px-4 py-1.5 text-[10px] font-bold uppercase tracking-widest text-slate-400 hover:text-white" onclick="runAction('forecast')">Forecast</button>
              <button class="px-4 py-1.5 text-[10px] font-bold uppercase tracking-widest text-slate-400 hover:text-white" onclick="runAction('doctor')">Doctor</button>
            </div>
          </div>
          <div class="bg-[#0d0e13] rounded-xl border border-outline-variant/20 overflow-hidden flex flex-col min-h-[400px]">
            <div class="bg-surface-container-high px-4 py-2 border-b border-outline-variant/20 flex justify-between items-center">
              <div class="flex gap-1.5"><div class="w-2.5 h-2.5 rounded-full bg-error/40"></div><div class="w-2.5 h-2.5 rounded-full bg-tertiary-container/40"></div><div class="w-2.5 h-2.5 rounded-full bg-primary-container/40"></div></div>
              <span class="text-[10px] font-mono text-outline uppercase tracking-widest" id="action-status">kinetic_shell@v2.4.0</span>
            </div>
            <pre id="action-output" class="p-6 font-mono text-sm leading-relaxed overflow-y-auto max-h-[350px] text-[#e1fdff] whitespace-pre-wrap">Run an action to see CLI output here.</pre>
          </div>
          <div class="glass-panel rounded-xl p-6">
            <div class="flex justify-between items-center mb-4"><h2 class="text-xl font-headline font-bold text-[#e1fdff]">Quota Analytics</h2><div class="text-xs uppercase tracking-widest text-on-surface-variant" id="quota-status">Probe the current or a selected account to load quota visuals.</div></div>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-4" id="quota-strip"></div>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4" id="quota-grid"></div>
            <div class="glass-panel rounded-xl p-4 mt-4">
              <div class="flex items-center justify-between mb-3"><h3 class="text-sm font-headline font-bold text-[#e1fdff]">Quota History</h3><span class="text-[10px] uppercase tracking-widest text-on-surface-variant" id="quota-history-status">Waiting for cached samples</span></div>
              <div id="quota-history-chart" class="min-h-[180px]"></div>
            </div>
          </div>
          <div class="glass-panel rounded-xl p-6">
            <h2 class="text-xl font-headline font-bold text-[#e1fdff] mb-4">Runtime Snapshot</h2>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-4" id="runtime-stats"></div>
          </div>
        </div>
        <div class="lg:col-span-4 space-y-6">
          <div class="analytics-header sticky-toolbar">
            <div><h2 class="section-title text-xl font-headline font-bold tracking-tight text-[#e1fdff]">Accounts</h2><p class="section-subtitle">Switch, inspect, and compare identities quickly.</p></div>
          </div>
          <div class="account-stack space-y-4" id="accounts"></div>
        </div>
      </div>
      </section>
      <section data-panel="accounts" class="content-panel hidden">
        <div class="glass-panel rounded-xl p-6">
          <div class="analytics-header sticky-toolbar"><div><h2 class="section-title text-xl font-headline font-bold text-[#e1fdff]">Accounts Matrix</h2><p class="section-subtitle">Filter and compare multiple accounts in one view.</p></div><div class="flex gap-2"><button id="accounts-view-grid" class="px-4 py-2 rounded-lg bg-primary-container text-[#00363a] text-xs uppercase tracking-widest font-headline">Grid</button><button id="accounts-view-table" class="px-4 py-2 rounded-lg bg-surface-container-high text-slate-200 text-xs uppercase tracking-widest font-headline">Table</button><button id="accounts-refresh" class="px-4 py-2 rounded-lg bg-surface-container-high text-slate-200 text-xs uppercase tracking-widest font-headline">Refresh</button></div></div>
          <div class="grid grid-cols-1 md:grid-cols-3 gap-3 mb-4">
            <select id="account-filter" class="bg-surface-container-high border-none rounded-lg text-sm"><option value="all">All accounts</option><option value="enabled">Enabled</option><option value="disabled">Disabled</option><option value="current">Current</option><option value="risky">High risk</option></select>
            <select id="account-sort" class="bg-surface-container-high border-none rounded-lg text-sm"><option value="index">Default order</option><option value="risk">Risk score</option><option value="recent">Recently used</option><option value="quota">Best quota</option></select>
            <input id="account-search" class="bg-surface-container-high border-none rounded-lg text-sm" placeholder="Search email or label" type="text" />
          </div>
          <div id="accounts-panel" class="space-y-4"></div>
        </div>
      </section>
      <section data-panel="quotas" class="content-panel hidden">
        <div class="glass-panel rounded-xl p-6">
          <h2 class="text-xl font-headline font-bold text-[#e1fdff] mb-4">Quota Deep Dive</h2>
          <div id="quota-panel-extended" class="space-y-4"></div>
        </div>
      </section>
      <section data-panel="security" class="content-panel hidden">
        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div class="glass-panel rounded-xl p-6"><h2 class="text-xl font-headline font-bold text-[#e1fdff] mb-4">Security Surface</h2><div id="security-surface" class="space-y-3 text-sm text-on-surface-variant"></div></div>
          <div class="glass-panel rounded-xl p-6"><h2 class="text-xl font-headline font-bold text-[#e1fdff] mb-4">Login Operations</h2><div id="security-ops" class="space-y-3 text-sm text-on-surface-variant"></div></div>
        </div>
      </section>
      <section data-panel="settings" class="content-panel hidden">
        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div class="glass-panel rounded-xl p-6"><h2 class="settings-section-title text-xl font-headline font-bold text-[#e1fdff] mb-4">Runtime Settings</h2><div id="settings-runtime" class="settings-grid space-y-3 text-sm text-on-surface-variant"></div><div id="settings-editor" class="settings-grid space-y-4 mt-6"></div><div class="settings-actions flex gap-2 flex-wrap mt-6"><button id="save-settings" class="px-4 py-2 rounded-lg bg-primary-container text-[#00363a] text-xs uppercase tracking-widest font-headline font-bold">Save Settings</button><button id="export-backup" class="px-4 py-2 rounded-lg bg-primary-container text-[#00363a] text-xs uppercase tracking-widest font-headline font-bold">Export Backup</button><label class="px-4 py-2 rounded-lg bg-surface-container-high text-slate-200 text-xs uppercase tracking-widest font-headline cursor-pointer">Import Backup<input id="import-backup-input" type="file" accept="application/json" class="hidden" /></label></div></div>
          <div class="glass-panel rounded-xl p-6"><h2 class="text-xl font-headline font-bold text-[#e1fdff] mb-4">Environment</h2><div id="settings-env" class="space-y-3 text-sm text-on-surface-variant"></div></div>
        </div>
      </section>
    </div>
  </main>
  <button id="fab-add-account" class="mobile-only-action fixed bottom-8 right-8 w-14 h-14 bg-gradient-to-br from-[#e1fdff] to-[#00f2ff] rounded-full shadow-2xl shadow-primary-container/40 items-center justify-center text-[#00363a] hover:scale-105 active:scale-95 transition-all z-50"><span class="material-symbols-outlined text-3xl font-bold">add</span></button>
  <div id="toast-root" class="fixed top-5 right-5 z-[80] flex flex-col gap-3"></div>
  <div id="account-modal" class="hidden fixed inset-0 z-[60] bg-black/60 backdrop-blur-sm p-6">
    <div class="max-w-3xl mx-auto mt-10 glass-panel rounded-2xl p-6">
      <div class="flex justify-between items-center mb-4"><h2 class="text-xl font-headline font-bold text-[#e1fdff]" id="account-modal-title">Account Detail</h2><button id="account-modal-close" class="px-3 py-2 rounded-lg bg-surface-container-high text-slate-200 text-xs uppercase tracking-widest">Close</button></div>
      <div id="account-modal-body" class="space-y-4 text-sm text-on-surface-variant"></div>
    </div>
  </div>
  <div id="activity-drawer" class="hidden fixed inset-y-0 right-0 z-[70] w-full max-w-xl bg-[#111217] border-l border-outline-variant/20 shadow-2xl p-6 overflow-y-auto">
    <div class="flex justify-between items-center mb-4"><h2 class="text-xl font-headline font-bold text-[#e1fdff]">Activity Timeline</h2><button id="activity-close" class="px-3 py-2 rounded-lg bg-surface-container-high text-slate-200 text-xs uppercase tracking-widest">Close</button></div>
    <div id="activity-log" class="space-y-3 text-sm text-on-surface-variant"></div>
  </div>

  <script>
    const initialQuotaPrefs = (() => {
      try {
        const raw = window.localStorage.getItem('codexQuotaPrefs');
        if (!raw) {
          return { mode: 'all', filter: 'all' };
        }
        const parsed = JSON.parse(raw);
        return {
          mode: parsed && parsed.mode === 'paged' ? 'paged' : 'all',
          filter: parsed && parsed.filter === 'low' ? 'low' : 'all',
        };
      } catch {
        return { mode: 'all', filter: 'all' };
      }
    })();

    const state = { loginId: null, loginPoll: null, loginPopup: null, loginPopupBound: false, quotaAutoProbeAt: {}, quotaBulkRefreshing: false, actionInFlight: false, oauthUrl: null, quota: null, quotaIndex: null, quotaLoading: false, quotaLoadingIndex: null, activePanel: 'dashboard', lastState: null, accountFilter: 'all', accountSort: 'index', accountSearch: '', accountModalIndex: null, accountView: 'grid', settings: null, quotaGalleryMode: initialQuotaPrefs.mode, quotaGalleryFilter: initialQuotaPrefs.filter };

    async function request(url, options = {}) {
      const response = await fetch(url, {
        headers: { 'Content-Type': 'application/json' },
        ...options,
      });
      const text = await response.text();
      const data = text ? JSON.parse(text) : {};
      if (!response.ok) {
        throw new Error(data.error || 'Request failed');
      }
      return data;
    }

    function showToast(message, tone = 'info') {
      const root = document.getElementById('toast-root');
      const toast = document.createElement('div');
      const toneClass = tone === 'error'
        ? 'border-error/40 bg-error/10 text-error'
        : tone === 'success'
          ? 'border-primary-container/40 bg-primary-container/10 text-primary-container'
          : 'border-secondary/40 bg-secondary/10 text-secondary';
      toast.className = 'glass-panel rounded-xl px-4 py-3 text-sm border ' + toneClass;
      toast.textContent = message;
      root.appendChild(toast);
      window.setTimeout(() => {
        toast.remove();
      }, 3200);
    }

    function resetLoginPopupState() {
      state.loginPopup = null;
      state.loginPopupBound = false;
    }

    function prepareLoginPopup() {
      try {
        if (state.loginPopup && !state.loginPopup.closed) {
          return state.loginPopup;
        }
        const popup = window.open('', '_blank');
        if (!popup) {
          resetLoginPopupState();
          return null;
        }
        popup.document.title = 'Codex OAuth Login';
        popup.document.body.innerHTML = '<div style="font-family: Inter, system-ui, sans-serif; padding: 24px; color: #111827; line-height: 1.5;"><strong>Preparing login...</strong><div style="margin-top: 8px; color: #4b5563;">The OAuth page will open here when it is ready.</div></div>';
        state.loginPopup = popup;
        state.loginPopupBound = false;
        return popup;
      } catch {
        resetLoginPopupState();
        return null;
      }
    }

    function bindLoginPopup(url) {
      if (!url || state.loginPopupBound) {
        return state.loginPopupBound;
      }
      const popup = state.loginPopup;
      if (!popup || popup.closed) {
        return false;
      }
      try {
        popup.location.replace(url);
        state.loginPopupBound = true;
        return true;
      } catch {
        return false;
      }
    }

    function getQuotaCacheTtlMs() {
      const configured = state.settings && Number.isFinite(state.settings.menuQuotaTtlMs)
        ? Number(state.settings.menuQuotaTtlMs)
        : 300000;
      return Math.max(60000, configured);
    }

    function isAutoQuotaFetchEnabled() {
      return !(state.settings && state.settings.menuAutoFetchLimits === false);
    }

    function scheduleNextQuotaAutoProbe(index, now = Date.now()) {
      state.quotaAutoProbeAt[String(index)] = now + getQuotaCacheTtlMs();
    }

    function isQuotaCacheStale(account, now = Date.now()) {
      if (!account || !account.cachedQuota || typeof account.cachedQuota.updatedAt !== 'number') {
        return true;
      }
      return now - account.cachedQuota.updatedAt >= getQuotaCacheTtlMs();
    }

    function quotaPriorityScore(account) {
      if (!account || !account.cachedQuota) return 101;
      const windows = [account.cachedQuota.primary, account.cachedQuota.secondary].filter(Boolean);
      const remaining = windows
        .map((value) => quotaRemainingPercent(value))
        .filter((value) => typeof value === 'number');
      return remaining.length ? Math.min(...remaining) : 101;
    }

    function quotaStatusForAccount(account, now = Date.now()) {
      if (!account || !account.cachedQuota) {
        return { label: 'Unknown', className: 'quota-status-stale' };
      }
      const lowestRemaining = quotaPriorityScore(account);
      if (lowestRemaining <= 25) {
        return { label: 'Critical', className: 'quota-status-critical' };
      }
      if (isQuotaCacheStale(account, now)) {
        return { label: 'Stale', className: 'quota-status-stale' };
      }
      return { label: 'Fresh', className: 'quota-status-fresh' };
    }

    function getQuotaSummaryItems(accounts, now = Date.now()) {
      const current = accounts.find((account) => account.isCurrent) || null;
      const lowest = accounts.length ? [...accounts].sort((left, right) => quotaPriorityScore(left) - quotaPriorityScore(right))[0] : null;
      const currentNextProbeAt = current ? Number(state.quotaAutoProbeAt[String(current.index)] || 0) : 0;
      return [
        {
          label: 'Current account',
          value: current ? String(current.email || current.label || current.accountId || ('Account ' + String(current.index + 1))) : 'No account selected',
        },
        {
          label: 'Lowest quota',
          value: lowest ? String(quotaPriorityScore(lowest)) + '% left on ' + String(lowest.email || lowest.label || lowest.accountId || ('Account ' + String(lowest.index + 1))) : 'No cached quota yet',
        },
        {
          label: 'Next auto refresh',
          value: !isAutoQuotaFetchEnabled()
            ? 'Disabled'
            : currentNextProbeAt
              ? formatCountdownMs(currentNextProbeAt - now)
              : 'Ready now',
        },
      ];
    }

    function renderQuotaSummary(accounts, now = Date.now()) {
      const root = document.getElementById('quota-summary-strip');
      if (!root) return;
      root.innerHTML = getQuotaSummaryItems(accounts, now).map((item) => {
        return '<div class="quota-summary-card"><span class="quota-summary-label">' + item.label + '</span><span class="quota-summary-value">' + item.value + '</span></div>';
      }).join('');
    }

    function shouldAutoProbeQuota(account, now = Date.now()) {
      if (!account || !isAutoQuotaFetchEnabled()) {
        return false;
      }
      const nextProbeAt = Number(state.quotaAutoProbeAt[String(account.index)] || 0);
      if (nextProbeAt > now) {
        return false;
      }
      return isQuotaCacheStale(account, now);
    }

    function renderSettingsEditor(settings) {
      if (!settings) return '<div class="text-sm text-on-surface-variant">Loading settings...</div>';
      const checkbox = (id, label, checked) => '<label class="flex items-center justify-between gap-3"><span>' + label + '</span><input id="' + id + '" type="checkbox" ' + (checked ? 'checked' : '') + ' class="rounded bg-surface-container-high" /></label>';
      return [
        checkbox('setting-show-recommendations', 'Show recommendations', settings.showRecommendations),
        checkbox('setting-show-quota-details', 'Show quota details', settings.showQuotaDetails),
        checkbox('setting-show-forecast-reasons', 'Show forecast reasons', settings.showForecastReasons),
        checkbox('setting-menu-auto-fetch', 'Auto fetch limits', settings.menuAutoFetchLimits),
        '<label class="flex items-center justify-between gap-3"><span>Quota cache TTL (ms)</span><input id="setting-quota-ttl" type="number" value="' + String(settings.menuQuotaTtlMs || 300000) + '" class="rounded bg-surface-container-high text-right w-32" /></label>',
        '<label class="flex items-center justify-between gap-3"><span>Accent color</span><select id="setting-accent" class="rounded bg-surface-container-high"><option value="green">green</option><option value="cyan">cyan</option><option value="blue">blue</option><option value="yellow">yellow</option></select></label>'
      ].join('');
    }

    function collectSettingsForm() {
      return {
        ...(state.settings || {}),
        showRecommendations: document.getElementById('setting-show-recommendations').checked,
        showQuotaDetails: document.getElementById('setting-show-quota-details').checked,
        showForecastReasons: document.getElementById('setting-show-forecast-reasons').checked,
        menuAutoFetchLimits: document.getElementById('setting-menu-auto-fetch').checked,
        menuQuotaTtlMs: Number.parseInt(document.getElementById('setting-quota-ttl').value || '300000', 10),
        uiAccentColor: document.getElementById('setting-accent').value || 'green',
      };
    }

    function formatTimeAgo(value) {
      if (!value) return 'never';
      const diff = Date.now() - value;
      const mins = Math.floor(diff / 60000);
      if (mins < 1) return 'just now';
      if (mins < 60) return mins + 'm ago';
      const hours = Math.floor(mins / 60);
      if (hours < 24) return hours + 'h ago';
      return Math.floor(hours / 24) + 'd ago';
    }

    function formatExpiry(value) {
      if (!value) return 'unknown';
      const diff = value - Date.now();
      if (diff <= 0) return 'expired';
      const mins = Math.floor(diff / 60000);
      if (mins < 60) return mins + 'm left';
      return Math.floor(mins / 60) + 'h left';
    }

    const KNOWN_TIMEZONE_LABELS = {
      'Asia/Jakarta': 'WIB',
      'Asia/Pontianak': 'WIB',
      'Asia/Makassar': 'WITA',
      'Asia/Jayapura': 'WIT',
    };

    function formatUtcOffsetLabel(date = new Date()) {
      const offsetMinutes = -date.getTimezoneOffset();
      const sign = offsetMinutes >= 0 ? '+' : '-';
      const absolute = Math.abs(offsetMinutes);
      const hours = Math.floor(absolute / 60);
      const minutes = absolute % 60;
      return 'UTC' + sign + String(hours) + (minutes ? ':' + String(minutes).padStart(2, '0') : '');
    }

    function getLocalTimezoneShortLabel(date = new Date()) {
      const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
      return KNOWN_TIMEZONE_LABELS[zone] || formatUtcOffsetLabel(date);
    }

    function getLocalTimezoneDescriptor(date = new Date()) {
      const shortLabel = getLocalTimezoneShortLabel(date);
      const utcLabel = formatUtcOffsetLabel(date);
      return shortLabel === utcLabel ? utcLabel : shortLabel + ' / ' + utcLabel;
    }

    function formatReset(value) {
      if (!value) return 'unknown';
      const date = new Date(value);
      if (Number.isNaN(date.getTime())) return 'unknown';
      return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false }) + ' ' + getLocalTimezoneShortLabel(date);
    }

    function updateQuotaTimezoneNote() {
      const note = document.getElementById('quota-timezone-note');
      if (!note) return;
      note.textContent = 'Reset time uses local browser time (' + getLocalTimezoneDescriptor() + ').';
    }

    function formatCountdownMs(ms) {
      if (ms <= 0) return 'refreshing soon';
      const totalSeconds = Math.ceil(ms / 1000);
      const minutes = Math.floor(totalSeconds / 60);
      const seconds = totalSeconds % 60;
      if (minutes <= 0) {
        return String(seconds) + 's';
      }
      return String(minutes) + 'm ' + String(seconds).padStart(2, '0') + 's';
    }

    function updateQuotaRefreshCountdown(now = Date.now()) {
      const label = document.getElementById('quota-refresh-countdown');
      if (!label) return;
      if (state.quotaBulkRefreshing) {
        label.textContent = 'Refreshing stale quotas...';
        return;
      }
      if (!isAutoQuotaFetchEnabled()) {
        label.textContent = 'Auto refresh off';
        return;
      }
      const accounts = state.lastState && Array.isArray(state.lastState.accounts) ? state.lastState.accounts : [];
      const current = accounts.find((account) => account.isCurrent) || accounts[0];
      if (!current) {
        label.textContent = 'No account selected';
        return;
      }
      const nextProbeAt = Number(state.quotaAutoProbeAt[String(current.index)] || 0);
      if (!nextProbeAt) {
        label.textContent = 'Auto refresh ready';
        return;
      }
      label.textContent = 'Auto refresh ' + formatCountdownMs(nextProbeAt - now);
    }

    function updateQuotaBulkRefreshButton() {
      const button = document.getElementById('refresh-visible-quotas');
      if (!button) return;
      button.disabled = state.quotaBulkRefreshing;
      button.textContent = state.quotaBulkRefreshing ? 'Refreshing stale...' : 'Refresh stale quotas';
    }

    function saveQuotaPreferences() {
      try {
        window.localStorage.setItem('codexQuotaPrefs', JSON.stringify({
          mode: state.quotaGalleryMode,
          filter: state.quotaGalleryFilter,
        }));
      } catch {
        // Ignore storage failures; UI still works with in-memory state.
      }
    }

    function syncQuotaControls() {
      document.getElementById('quota-mode-paged').classList.toggle('active', state.quotaGalleryMode === 'paged');
      document.getElementById('quota-mode-all').classList.toggle('active', state.quotaGalleryMode === 'all');
      document.getElementById('quota-filter-all').classList.toggle('active', state.quotaGalleryFilter === 'all');
      document.getElementById('quota-filter-low').classList.toggle('active', state.quotaGalleryFilter === 'low');
    }

    function formatQuotaWindowLabel(windowMinutes) {
      if (!windowMinutes || !Number.isFinite(windowMinutes) || windowMinutes <= 0) return 'quota';
      if (windowMinutes % 1440 === 0) return String(windowMinutes / 1440) + 'd';
      if (windowMinutes % 60 === 0) return String(windowMinutes / 60) + 'h';
      return String(windowMinutes) + 'm';
    }

    function meterTone(usedPercent) {
      if (typeof usedPercent !== 'number') return 'good';
      if (usedPercent >= 90) return 'danger';
      if (usedPercent >= 70) return 'warn';
      return 'good';
    }

    function renderQuotaWindow(label, value) {
      const used = value && typeof value.usedPercent === 'number' ? value.usedPercent : null;
      const left = used === null ? 'unknown' : String(Math.max(0, Math.round(100 - used))) + '% left';
      const tone = meterTone(used);
      const width = used === null ? 8 : Math.max(4, Math.min(100, Math.round(100 - used)));
      const windowLabel = formatQuotaWindowLabel(value && value.windowMinutes ? value.windowMinutes : null);
      return [
        '<div class="quota-card">',
        '<div class="quota-head"><strong>' + label + ' <span class="tiny">' + windowLabel + '</span></strong><span class="chip ' + tone + '">' + left + '</span></div>',
        '<div class="meter ' + (tone === 'good' ? '' : tone) + '"><span style="width:' + width + '%"></span></div>',
        '<div class="tiny" style="margin-top:8px;">Window ' + String(value && value.windowMinutes ? value.windowMinutes : 'unknown') + ' min. Resets ' + formatReset(value && value.resetAtMs ? value.resetAtMs : null) + '.</div>',
        '</div>',
      ].join('');
    }

    function renderStackedQuotaBar(value) {
      const used = value && typeof value.usedPercent === 'number' ? Math.max(0, Math.min(100, Math.round(value.usedPercent))) : null;
      if (used === null) {
        return '<div class="stacked"><div class="stacked-left" style="width:100%"></div></div>';
      }
      const left = Math.max(0, 100 - used);
      return [
        '<div class="stacked">',
        '<div class="stacked-used" style="width:' + String(used) + '%"></div>',
        '<div class="stacked-left" style="width:' + String(left) + '%"></div>',
        '</div>',
      ].join('');
    }

    function renderSparklineFromQuota(quota) {
      if (!quota) return '';
      const points = [quota.primary, quota.secondary]
        .map((value, index) => {
          const used = value && typeof value.usedPercent === 'number' ? Math.max(0, Math.min(100, value.usedPercent)) : 50;
          const x = index === 0 ? 8 : 92;
          const y = 24 - Math.round((100 - used) * 0.2);
          return String(x) + ',' + String(y);
        })
        .join(' ');
      return [
        '<svg class="sparkline" viewBox="0 0 100 28" preserveAspectRatio="none" aria-hidden="true">',
        '<polyline fill="none" stroke="#53a7ff" stroke-width="2.5" points="' + points + '"></polyline>',
        '</svg>',
      ].join('');
    }

    function renderMiniQuotaBars(quota) {
      if (!quota) {
        return '<div class="empty-state">No cached quota yet. Run <strong class="muted-strong">Refresh quota</strong> to seed this card.</div>';
      }
      const windows = [
        ['Short window', quota.primary || {}],
        ['Long window', quota.secondary || {}],
      ];
      return [
        '<div class="mini-quota">',
        ...windows.map(([label, value]) => {
          const used = value && typeof value.usedPercent === 'number' ? Math.max(0, Math.min(100, Math.round(value.usedPercent))) : null;
          const left = used === null ? 'n/a' : String(Math.max(0, 100 - used)) + '% left';
          const windowLabel = formatQuotaWindowLabel(value && value.windowMinutes ? value.windowMinutes : null);
          return [
            '<div class="mini-row">',
            '<div class="mini-head"><span class="tiny">' + label + ' ' + windowLabel + '</span><span class="tiny">' + left + '</span></div>',
            renderStackedQuotaBar(value),
            '</div>',
          ].join('');
        }).join(''),
        renderSparklineFromQuota(quota),
        '<div class="tiny">Cached ' + formatTimeAgo(quota.updatedAt) + (quota.planType ? ', ' + quota.planType : '') + '.</div>',
        '</div>',
      ].join('');
    }

    function quotaRemainingPercent(value) {
      const used = value && typeof value.usedPercent === 'number' ? Math.max(0, Math.min(100, Math.round(value.usedPercent))) : null;
      return used === null ? null : Math.max(0, 100 - used);
    }

    function quotaLabelForWindow(value, index) {
      const minutes = value && value.windowMinutes ? value.windowMinutes : null;
      if (minutes === 300) return '5-hour limit';
      if (minutes === 10080) return index === 2 ? 'Code review weekly limit' : 'Weekly limit';
      return formatQuotaWindowLabel(minutes) + ' limit';
    }

    function quotaPercentLeft(value) {
      const remaining = quotaRemainingPercent(value);
      return remaining === null ? 'n/a' : String(remaining) + '%';
    }

    function quotaFillWidth(value) {
      const remaining = quotaRemainingPercent(value);
      return remaining === null ? 8 : Math.max(4, remaining);
    }

    function quotaFillColor(value) {
      const remaining = quotaRemainingPercent(value);
      if (remaining === null) {
        return 'linear-gradient(90deg, #7dd3fc, #22d3ee)';
      }
      const hue = Math.round((remaining / 100) * 120);
      const hueEnd = Math.max(0, hue - 12);
      return 'linear-gradient(90deg, hsl(' + String(hue) + ' 55% 62%), hsl(' + String(hueEnd) + ' 60% 55%))';
    }

    function getQuotaGalleryAccounts(data) {
      const accounts = Array.isArray(data && data.accounts)
        ? data.accounts.filter((account) => account.cachedQuota)
        : [];
      accounts.sort((left, right) => {
        const currentDelta = Number(Boolean(right.isCurrent)) - Number(Boolean(left.isCurrent));
        if (currentDelta !== 0) return currentDelta;
        const priorityDelta = quotaPriorityScore(left) - quotaPriorityScore(right);
        if (priorityDelta !== 0) return priorityDelta;
        return left.index - right.index;
      });
      const filtered = state.quotaGalleryFilter === 'low'
        ? accounts.filter((account) => quotaPriorityScore(account) <= 40)
        : accounts;
      return state.quotaGalleryMode === 'paged' ? filtered.slice(0, 6) : filtered;
    }

    function renderQuotaGallery(data) {
      const root = document.getElementById('quota-gallery');
      const count = document.getElementById('quota-gallery-count');
      syncQuotaControls();
      const allAccounts = Array.isArray(data && data.accounts) ? data.accounts.filter((account) => account.cachedQuota) : [];
      const accounts = getQuotaGalleryAccounts(data);
      const total = allAccounts.length;
      renderQuotaSummary(allAccounts, data && data.now ? data.now : Date.now());
      count.textContent = total
        ? accounts.length !== total
          ? '(' + String(accounts.length) + '/' + String(total) + ')'
          : '(' + String(total) + ')'
        : '';
      if (!accounts.length) {
        root.innerHTML = total
          ? '<div class="quota-gallery-empty">No quota cards match the current filter. Switch back to <strong class="muted-strong">All quotas</strong> to see every cached account.</div>'
          : '<div class="quota-gallery-empty">No cached quota data yet. Use <strong class="muted-strong">Refresh quota</strong> on one or more accounts first.</div>';
        return;
      }
      root.innerHTML = accounts.map((account) => {
        const quota = account.cachedQuota;
        const rows = [quota.primary, quota.secondary].filter(Boolean);
        const isRefreshing = state.quotaLoading && state.quotaLoadingIndex === account.index;
        const quotaStatus = quotaStatusForAccount(account, data && data.now ? data.now : Date.now());
        const statusHelp = quotaStatus.label === 'Fresh'
          ? 'Fresh = cached quota is still within the configured TTL.'
          : quotaStatus.label === 'Stale'
            ? 'Stale = cached quota is older than the configured TTL and should be refreshed.'
            : 'Critical = lowest remaining quota is at or below 25%.';
        return [
          '<article class="quota-hero-card' + (isRefreshing ? ' loading' : '') + (quotaStatus.label === 'Critical' ? ' critical' : '') + '">',
          '<div class="quota-hero-head"><div class="quota-hero-title"><span class="quota-pill">Codex</span><h3>' + String(account.email || account.label || account.accountId || 'Account') + '</h3></div><div class="quota-hero-actions">' + (account.isCurrent ? '' : '<button class="quota-set-current-btn" onclick="switchAccount(' + account.index + ')">Set current</button>') + '<button class="quota-refresh-btn" onclick="probeQuota(' + account.index + ')"' + (isRefreshing ? ' disabled' : '') + '><span class="quota-refresh-icon">↻</span>' + (isRefreshing ? 'Refreshing...' : 'Refresh quota') + '</button></div></div>',
          '<div class="quota-plan-line"><div class="quota-plan">Plan<strong>' + String(quota.planType || 'Unknown') + '</strong></div><div class="flex items-center gap-2">' + (account.isCurrent ? '<span class="quota-current-badge">Current</span>' : '') + '<span class="quota-status-badge ' + quotaStatus.className + '" title="' + statusHelp + '">' + quotaStatus.label + '</span></div></div>',
          '<div class="quota-updated-meta">Updated ' + formatTimeAgo(quota.updatedAt) + '</div>',
          rows.map((row, index) => {
            return [
              '<div class="quota-row">',
              '<div class="quota-row-head"><span class="quota-row-label">' + quotaLabelForWindow(row, index) + '</span><span class="quota-row-meta"><strong>' + quotaPercentLeft(row) + '</strong><span>reset ' + formatReset(row && row.resetAtMs ? row.resetAtMs : null) + '</span></span></div>',
              '<div class="quota-track"><div class="quota-fill" style="width:' + String(quotaFillWidth(row)) + '%; background:' + quotaFillColor(row) + '"></div></div>',
              '</div>'
            ].join('');
          }).join(''),
          '</article>'
        ].join('');
      }).join('');
    }

    function renderHistoryChart(quota) {
      if (!quota || !Array.isArray(quota.history) || quota.history.length < 2) {
        return '<div class="empty-state">Need at least two cached live quota samples to draw a trend. Run <strong class="muted-strong">Refresh quota</strong> a few times to build history.</div>';
      }
      const width = 600;
      const height = 180;
      const pointsFor = (key) => quota.history.map((entry, index) => {
        const used = typeof entry[key] === 'number' ? Math.max(0, Math.min(100, entry[key])) : 50;
        const x = Math.round((index / Math.max(1, quota.history.length - 1)) * (width - 20)) + 10;
        const y = Math.round(height - 20 - ((100 - used) / 100) * (height - 40));
        return String(x) + ',' + String(y);
      }).join(' ');
      return [
        '<div class="chart-shell">',
        '<svg viewBox="0 0 ' + String(width) + ' ' + String(height) + '" class="w-full h-[180px]">',
        '<path d="M10 160 H590" stroke="rgba(132,148,149,.35)" stroke-width="1" fill="none"></path>',
        '<path d="M10 120 H590" stroke="rgba(132,148,149,.14)" stroke-width="1" fill="none"></path>',
        '<path d="M10 80 H590" stroke="rgba(132,148,149,.14)" stroke-width="1" fill="none"></path>',
        '<path d="M10 40 H590" stroke="rgba(132,148,149,.14)" stroke-width="1" fill="none"></path>',
        '<polyline fill="none" stroke="#00f2ff" stroke-width="3" points="' + pointsFor('primaryUsedPercent') + '"></polyline>',
        '<polyline fill="none" stroke="#dcb8ff" stroke-width="3" points="' + pointsFor('secondaryUsedPercent') + '"></polyline>',
        '</svg>',
        '<div class="chart-legend"><span><span class="chart-dot" style="background:#00f2ff"></span>Primary trend</span><span><span class="chart-dot" style="background:#dcb8ff"></span>Secondary trend</span></div>',
        '</div>'
      ].join('');
    }

    function getFilteredAccounts(data) {
      const accounts = Array.isArray(data && data.accounts) ? [...data.accounts] : [];
      const query = state.accountSearch.trim().toLowerCase();
      const filtered = accounts.filter((account) => {
        if (state.accountFilter === 'enabled' && !account.enabled) return false;
        if (state.accountFilter === 'disabled' && account.enabled) return false;
        if (state.accountFilter === 'current' && !account.isCurrent) return false;
        if (state.accountFilter === 'risky' && account.riskLevel !== 'high') return false;
        if (query && !String(account.label + ' ' + (account.email || '') + ' ' + (account.accountId || '')).toLowerCase().includes(query)) return false;
        return true;
      });
      filtered.sort((a, b) => {
        if (state.accountSort === 'risk') return Number(b.riskScore || 0) - Number(a.riskScore || 0);
        if (state.accountSort === 'recent') return Number(b.lastUsed || 0) - Number(a.lastUsed || 0);
        if (state.accountSort === 'quota') {
          const aQuota = a.cachedQuota && a.cachedQuota.primary && typeof a.cachedQuota.primary.usedPercent === 'number' ? a.cachedQuota.primary.usedPercent : 100;
          const bQuota = b.cachedQuota && b.cachedQuota.primary && typeof b.cachedQuota.primary.usedPercent === 'number' ? b.cachedQuota.primary.usedPercent : 100;
          return aQuota - bQuota;
        }
        return Number(a.index) - Number(b.index);
      });
      return filtered;
    }

    function openAccountModal(index) {
      state.accountModalIndex = index;
      const data = state.lastState;
      const account = data && data.accounts ? data.accounts.find((item) => item.index === index) : null;
      if (!account) return;
      document.getElementById('account-modal-title').textContent = String(account.label);
      document.getElementById('account-modal-body').innerHTML = [
        '<div class="grid grid-cols-1 md:grid-cols-2 gap-4">',
        '<div class="glass-panel rounded-xl p-4"><div class="text-[10px] uppercase tracking-widest text-on-surface-variant mb-2 compact-label">Identity</div><div class="text-[#e1fdff] font-mono text-sm" style="line-height:1.6;">' + String(account.email || account.accountId || account.accountLabel || 'unknown') + '</div></div>',
        '<div class="glass-panel rounded-xl p-4"><div class="text-[10px] uppercase tracking-widest text-on-surface-variant mb-2 compact-label">Forecast</div><div class="text-[#e1fdff]" style="line-height:1.6;">' + String(account.availability) + ' | risk ' + String(account.riskScore) + '</div></div>',
        '</div>',
        '<div class="glass-panel rounded-xl p-4">' + renderMiniQuotaBars(account.cachedQuota) + '</div>',
        '<div class="glass-panel rounded-xl p-4">' + renderHistoryChart(account.cachedQuota) + '</div>'
      ].join('');
      document.getElementById('account-modal').classList.remove('hidden');
    }

    function closeAccountModal() {
      state.accountModalIndex = null;
      document.getElementById('account-modal').classList.add('hidden');
    }

    function renderAccountTable(accounts) {
      if (!accounts.length) return '<div class="empty-state">No accounts match the current filter. Try clearing search or switching filter mode.</div>';
      return [
        '<div class="account-table-wrap overflow-auto"><table class="w-full text-sm">',
        '<thead><tr class="text-left text-on-surface-variant"><th class="pb-3">Account</th><th class="pb-3">State</th><th class="pb-3">Risk</th><th class="pb-3">Quota</th><th class="pb-3">Actions</th></tr></thead><tbody>',
        accounts.map((account) => {
          const quota = account.cachedQuota && account.cachedQuota.primary && typeof account.cachedQuota.primary.usedPercent === 'number' ? String(Math.max(0, 100 - Math.round(account.cachedQuota.primary.usedPercent))) + '%' : 'n/a';
          return '<tr class="border-t border-outline-variant/20"><td class="py-3"><div class="font-semibold text-[#e1fdff]">' + account.label + '</div><div class="text-[10px] font-mono text-outline">' + (account.email || account.accountId || '') + '</div></td><td class="py-3">' + (account.enabled ? 'enabled' : 'disabled') + (account.isCurrent ? ' / current' : '') + '</td><td class="py-3">' + account.riskLevel + ' (' + String(account.riskScore) + ')</td><td class="py-3">' + quota + '</td><td class="py-3"><div class="flex gap-2 flex-wrap"><button class="text-secondary" onclick="openAccountModal(' + account.index + ')">Details</button><button class="text-primary-container" onclick="switchAccount(' + account.index + ')">Set current</button><button class="text-on-surface-variant" onclick="probeQuota(' + account.index + ')">Refresh quota</button></div></td></tr>';
        }).join(''),
        '</tbody></table></div>'
      ].join('');
    }

    async function loadSettings() {
      const data = await request('/api/settings');
      state.settings = data;
      document.getElementById('settings-editor').innerHTML = renderSettingsEditor(data);
      const accent = document.getElementById('setting-accent');
      if (accent && data.uiAccentColor) accent.value = data.uiAccentColor;
    }

    async function saveSettingsFromUi() {
      const next = collectSettingsForm();
      await request('/api/settings', { method: 'POST', body: JSON.stringify(next) });
      state.settings = next;
      state.quotaAutoProbeAt = {};
      showToast('Settings saved', 'success');
      await loadState();
    }

    async function loadActivityLog() {
      const data = await request('/api/activity');
      document.getElementById('activity-log').innerHTML = data.entries.length
        ? data.entries.map((entry) => '<div class="glass-panel rounded-xl p-4 timeline-entry"><div class="flex justify-between gap-3"><div><div class="text-[#e1fdff] font-medium">' + String(entry.action) + ' · ' + String(entry.outcome) + '</div><div class="text-xs text-on-surface-variant" style="line-height:1.6; margin-top:.35rem;">' + String(entry.actor) + ' → ' + String(entry.resource) + '</div></div><div class="text-[10px] font-mono text-on-surface-variant">' + String(entry.timestamp) + '</div></div></div>').join('')
        : '<div class="empty-state">No audit activity found yet. Logged auth and management events will appear here.</div>';
    }

    function renderSecuritySurface(data) {
      const runtime = data && data.runtime ? data.runtime : null;
      const parts = [
        '<div class="flex justify-between"><span>Storage health</span><span class="text-[#e1fdff]">' + String(data ? data.storageHealth : 'unknown') + '</span></div>',
        '<div class="flex justify-between"><span>Accounts configured</span><span class="text-[#e1fdff]">' + String(data && data.accounts ? data.accounts.length : 0) + '</span></div>',
        '<div class="flex justify-between"><span>Auth refresh requests</span><span class="text-[#e1fdff]">' + String(runtime ? runtime.authRefreshRequests : 0) + '</span></div>',
        '<div class="flex justify-between"><span>Diagnostic probes</span><span class="text-[#e1fdff]">' + String(runtime ? runtime.diagnosticProbeRequests : 0) + '</span></div>'
      ];
      return parts.join('');
    }

    function renderSettingsRuntime(data) {
      return [
        '<div class="flex justify-between"><span>Storage path</span><span class="text-[#e1fdff] text-right break-all ml-4">' + String(data ? data.storagePath : 'unknown') + '</span></div>',
        '<div class="flex justify-between"><span>Current recommendation</span><span class="text-[#e1fdff] text-right ml-4">' + String(data && data.recommendation ? data.recommendation.reason : 'none') + '</span></div>',
        '<div class="flex justify-between"><span>Quota model</span><span class="text-[#e1fdff]">' + String(state.quota && state.quota.model ? state.quota.model : 'gpt-5-codex') + '</span></div>'
      ].join('');
    }

    function renderSettingsEnv() {
      return [
        '<div class="flex justify-between"><span>Dashboard host</span><span class="text-[#e1fdff]">browser local</span></div>',
        '<div class="flex justify-between"><span>OAuth callback</span><span class="text-[#e1fdff]">1455</span></div>',
        '<div class="flex justify-between"><span>Web dashboard</span><span class="text-[#e1fdff]">1456</span></div>'
      ].join('');
    }

    function renderSecondaryPanels(data) {
      const filteredAccounts = getFilteredAccounts(data);
      document.getElementById('accounts-panel').innerHTML = state.accountView === 'table'
        ? renderAccountTable(filteredAccounts)
        : filteredAccounts.length ? filteredAccounts.map(accountCard).join('') : '<div class="empty-state">No accounts match the current filter. Try clearing search or switching filter mode.</div>';
      document.getElementById('quota-panel-extended').innerHTML = [
        '<div class="grid grid-cols-1 md:grid-cols-2 gap-4">' + document.getElementById('quota-strip').innerHTML + '</div>',
        '<div class="grid grid-cols-1 md:grid-cols-2 gap-4">' + document.getElementById('quota-grid').innerHTML + '</div>',
        '<div class="glass-panel rounded-xl p-4">' + renderHistoryChart(state.quota) + '</div>'
      ].join('');
      document.getElementById('quota-history-chart').innerHTML = renderHistoryChart(state.quota);
      document.getElementById('quota-history-status').textContent = state.quota && state.quota.history && state.quota.history.length > 1 ? String(state.quota.history.length) + ' cached samples' : 'Waiting for cached samples';
      document.getElementById('security-surface').innerHTML = renderSecuritySurface(data);
      document.getElementById('security-ops').innerHTML = state.loginId ? '<div>Active login operation in progress.</div>' : '<div>No active login operation.</div>';
      document.getElementById('settings-runtime').innerHTML = renderSettingsRuntime(data);
      document.getElementById('settings-env').innerHTML = renderSettingsEnv();
    }

    function setActivePanel(name) {
      state.activePanel = name;
      document.querySelectorAll('.content-panel').forEach((panel) => {
        panel.classList.toggle('hidden', panel.dataset.panel !== name);
      });
      document.querySelectorAll('.sidebar-link').forEach((link) => {
        const active = link.dataset.section === name;
        link.className = active
          ? 'sidebar-link text-[#00F2FF] bg-[#1e1f25] border-l-2 border-[#00F2FF] flex items-center gap-3 px-4 py-3 rounded-r-lg w-full text-left'
          : 'sidebar-link text-slate-500 hover:text-[#e1fdff] hover:bg-[#34343a] flex items-center gap-3 px-4 py-3 rounded-lg transition-all w-full text-left';
      });
      document.querySelectorAll('.topnav-link').forEach((link) => {
        const active = link.dataset.section === name;
        link.className = active
          ? 'topnav-link font-headline uppercase tracking-widest text-xs text-[#00F2FF] border-b border-[#00F2FF] pb-1'
          : 'topnav-link font-headline uppercase tracking-widest text-xs text-slate-400 hover:text-[#e1fdff]';
      });
    }

    function renderQuotaStripItem(value) {
      const used = value && typeof value.usedPercent === 'number' ? value.usedPercent : null;
      const left = used === null ? 'unknown' : Math.max(0, Math.round(100 - used));
      const tone = meterTone(used);
      const width = used === null ? 8 : Math.max(4, Math.min(100, left));
      const label = formatQuotaWindowLabel(value && value.windowMinutes ? value.windowMinutes : null);
      return [
        '<div class="quota-card">',
        '<div class="quota-head"><strong>' + label + '</strong><span class="chip ' + tone + '">' + (used === null ? 'n/a' : String(left) + '%') + '</span></div>',
        '<div class="meter ' + (tone === 'good' ? '' : tone) + '"><span style="width:' + width + '%"></span></div>',
        '<div class="tiny" style="margin-top:8px;">Resets ' + formatReset(value && value.resetAtMs ? value.resetAtMs : null) + '</div>',
        '</div>',
      ].join('');
    }

    function renderQuotaPanel() {
      const root = document.getElementById('quota-grid');
      const strip = document.getElementById('quota-strip');
      const status = document.getElementById('quota-status');
      if (state.quotaLoading) {
        status.textContent = 'Loading live quota...';
        strip.innerHTML = '<div class="skeleton skeleton-block"></div><div class="skeleton skeleton-block"></div>';
        root.innerHTML = '<div class="skeleton skeleton-block"></div><div class="skeleton skeleton-block"></div>';
        return;
      }
      if (!state.quota) {
        status.textContent = 'Probe the current or a selected account to load quota visuals.';
        strip.innerHTML = '<div class="empty-state">No live quota selected yet.</div>';
        root.innerHTML = '<div class="empty-state">Choose an account and run <strong class="muted-strong">Refresh quota</strong> to populate analytics.</div>';
        return;
      }
      status.textContent = 'Showing quota for account ' + String(state.quotaIndex + 1) + '. Status ' + String(state.quota.status) + (state.quota.planType ? ', plan ' + String(state.quota.planType) : '') + (state.quota.activeLimit ? ', active limit ' + String(state.quota.activeLimit) : '');
      strip.innerHTML = [
        renderQuotaStripItem(state.quota.primary || {}),
        renderQuotaStripItem(state.quota.secondary || {}),
      ].join('');
      root.innerHTML = [
        '<div class="quota-card"><div class="quota-head"><strong>Analytics view</strong><span class="chip ' + meterTone(state.quota.primary && typeof state.quota.primary.usedPercent === 'number' ? state.quota.primary.usedPercent : null) + '">' + String(state.quota.model || 'codex') + '</span></div>' + renderStackedQuotaBar(state.quota.primary || {}) + '<div class="tiny" style="margin-top:8px;">Short window used vs remaining.</div></div>',
        '<div class="quota-card"><div class="quota-head"><strong>Long horizon</strong><span class="chip ' + meterTone(state.quota.secondary && typeof state.quota.secondary.usedPercent === 'number' ? state.quota.secondary.usedPercent : null) + '">' + formatQuotaWindowLabel(state.quota.secondary && state.quota.secondary.windowMinutes ? state.quota.secondary.windowMinutes : null) + '</span></div>' + renderStackedQuotaBar(state.quota.secondary || {}) + '<div class="tiny" style="margin-top:8px;">Long window used vs remaining.</div></div>',
        renderQuotaWindow('Primary window', state.quota.primary || {}),
        renderQuotaWindow('Secondary window', state.quota.secondary || {}),
      ].join('');
    }

    function renderSidebarRuntimeBars(runtime) {
      const entries = runtime ? [
        ['Auth Loads', Math.min(100, Math.max(0, runtime.responsesRequests % 101)), 'text-primary-container', 'bg-primary-container'],
        ['Forecast API', Math.min(100, Math.max(0, runtime.diagnosticProbeRequests % 101)), 'text-secondary', 'bg-secondary'],
      ] : [
        ['Auth Loads', 0, 'text-primary-container', 'bg-primary-container'],
        ['Forecast API', 0, 'text-secondary', 'bg-secondary'],
      ];
      return entries.map(([label, value, textClass, barClass]) => [
        '<div class="space-y-2">',
        '<div class="flex justify-between text-[10px]"><span class="text-on-surface-variant">' + label + '</span><span class="' + textClass + '">' + String(value) + '%</span></div>',
        '<div class="h-1 bg-surface-container-highest rounded-full overflow-hidden"><div class="h-full ' + barClass + '" style="width:' + String(value) + '%"></div></div>',
        '</div>'
      ].join('')).join('');
    }

    function runtimeCards(runtime) {
      const entries = runtime ? [
        ['Responses', String(runtime.responsesRequests)],
        ['Refresh', String(runtime.authRefreshRequests)],
        ['Probes', String(runtime.diagnosticProbeRequests)],
        ['Budget Exhaustions', String(runtime.budgetExhaustions)],
        ['Pool Cooldown', runtime.poolCooldownRemaining || 'none'],
        ['Server Cooldown', runtime.serverCooldownRemaining || 'none'],
      ] : [['Runtime', 'No snapshot yet'], ['Refresh', 'n/a'], ['Probes', 'n/a'], ['Cooldown', 'n/a']];
      return entries.map(([label, value]) => '<div class="glass-panel rounded-xl p-4"><div class="text-[10px] uppercase tracking-widest text-on-surface-variant mb-2">' + label + '</div><div class="text-xl font-headline font-bold text-[#e1fdff]">' + value + '</div></div>').join('');
    }

    function riskTone(level) {
      if (level === 'high') return 'text-error border-error/30 bg-error/10';
      if (level === 'medium') return 'text-tertiary-container border-tertiary-container/30 bg-tertiary-container/10';
      return 'text-primary-container border-primary-container/30 bg-primary-container/10';
    }

    function rankTone(rank) {
      if (rank === 0) return 'rank-top';
      if (rank === 1) return 'rank-mid';
      return 'rank-low';
    }

    function accountCard(account) {
      const accounts = Array.isArray(state.lastState && state.lastState.accounts) ? [...state.lastState.accounts] : [];
      const ranked = accounts.sort((a, b) => Number(b.riskScore || 0) - Number(a.riskScore || 0));
      const rank = Math.max(0, ranked.findIndex((item) => item.index === account.index));
      const chips = [
        '<span class="px-2 py-0.5 rounded text-[10px] uppercase tracking-wider border ' + (account.enabled ? 'text-primary-container border-primary-container/30 bg-primary-container/10' : 'text-error border-error/30 bg-error/10') + '">' + (account.enabled ? 'enabled' : 'disabled') + '</span>',
        '<span class="px-2 py-0.5 rounded text-[10px] uppercase tracking-wider border ' + (account.hasUsableAccessToken ? 'text-secondary border-secondary/30 bg-secondary/10' : 'text-tertiary-container border-tertiary-container/30 bg-tertiary-container/10') + '">' + (account.hasUsableAccessToken ? 'token ready' : 'token stale') + '</span>',
        account.isCurrent ? '<span class="px-2 py-0.5 rounded text-[10px] uppercase tracking-wider border text-[#00363a] border-primary-container bg-primary-container">current</span>' : '',
        '<span class="px-2 py-0.5 rounded text-[10px] uppercase tracking-wider border ' + riskTone(account.riskLevel) + '">risk ' + account.riskLevel + '</span>',
      ].filter(Boolean).join('');

      return [
        '<article class="bg-surface-container border-l-2 ' + (account.isCurrent ? 'border-primary-container' : account.enabled ? 'border-secondary' : 'border-outline-variant/40 opacity-70') + ' p-5 rounded-lg hover:bg-surface-container-high transition-colors">',
        '<div class="account-header flex justify-between items-start mb-3 gap-3">',
        '<div>',
        '<div class="flex items-center gap-3"><span class="rank-badge ' + rankTone(rank) + '">#' + String(rank + 1) + '</span><h3 class="font-bold text-[#e1fdff]">' + account.label + '</h3></div>',
        '<div class="text-[10px] font-mono text-outline">' + (account.email || account.accountLabel || account.accountId || 'No identity label') + '</div>',
        '<div class="text-[10px] font-mono text-on-surface-variant mt-1 compact-label">availability ' + account.availability + ' | score ' + String(account.riskScore) + '</div>',
        '</div>',
        '<div class="flex flex-wrap justify-end gap-2">' + chips + '</div>',
        '</div>',
        '<div class="text-xs text-on-surface-variant mt-3" style="line-height:1.55;">Last used ' + formatTimeAgo(account.lastUsed) + '. Token ' + formatExpiry(account.expiresAt) + '.' + (account.reason ? ' ' + account.reason : '') + '</div>',
        renderMiniQuotaBars(account.cachedQuota),
        '<div class="account-actions flex gap-2 flex-wrap mt-4">',
        '<button class="border border-secondary/30 text-secondary px-3 py-1.5 rounded text-[10px] font-bold uppercase tracking-wider" onclick="openAccountModal(' + account.index + ')">Details</button>',
        '<button class="' + (account.isCurrent ? 'border border-outline-variant/30 text-on-surface-variant' : 'bg-[#e1fdff] text-[#00363a]') + ' px-3 py-1.5 rounded text-[10px] font-bold uppercase tracking-wider" onclick="switchAccount(' + account.index + ')" ' + (account.isCurrent ? 'disabled' : '') + '>Set Current</button>',
        '<button class="border border-outline-variant/30 text-on-surface-variant px-3 py-1.5 rounded text-[10px] font-bold uppercase tracking-wider" onclick="toggleAccount(' + account.index + ')">' + (account.enabled ? 'Disable' : 'Enable') + '</button>',
        '<button class="border border-outline-variant/30 text-on-surface-variant px-3 py-1.5 rounded text-[10px] font-bold uppercase tracking-wider" onclick="probeQuota(' + account.index + ')">Refresh Quota</button>',
        '<button class="text-error/80 px-2 py-1.5 rounded text-[10px] font-bold uppercase tracking-wider" onclick="deleteAccount(' + account.index + ')">Delete</button>',
        '</div>',
        '</article>',
      ].join('');
    }

    async function loadState() {
      try {
        const data = await request('/api/state');
        document.getElementById('storage-path').textContent = String(data.storagePath) + ' (' + String(data.storageHealth) + ')';
        document.getElementById('recommendation').textContent = data.recommendation && data.recommendation.recommendedIndex !== null
          ? 'Account ' + String(data.recommendation.recommendedIndex + 1) + ': ' + String(data.recommendation.reason)
          : 'No recommendation yet';
        document.getElementById('switch-recommended').disabled = !(data.recommendation && data.recommendation.recommendedIndex !== null);
        document.getElementById('switch-recommended').dataset.index = data.recommendation && data.recommendation.recommendedIndex !== null ? String(data.recommendation.recommendedIndex) : '';
        document.getElementById('runtime-stats').innerHTML = runtimeCards(data.runtime);
        document.getElementById('sidebar-runtime-bars').innerHTML = renderSidebarRuntimeBars(data.runtime);
        document.getElementById('accounts').innerHTML = data.accounts.length
          ? data.accounts.map(accountCard).join('')
          : '<div class="text-on-surface-variant text-sm">No accounts configured yet. Use Add Account to start OAuth login.</div>';
        state.lastState = data;
        renderQuotaGallery(data);
        renderSecondaryPanels(data);
        updateQuotaTimezoneNote();
        updateQuotaRefreshCountdown(data.now || Date.now());
        updateQuotaBulkRefreshButton();
        if (!state.settings) {
          void loadSettings();
        }
        if (data.accounts && data.accounts.length) {
          const current = data.accounts.find((account) => account.isCurrent) || data.accounts[0];
          if (current && shouldAutoProbeQuota(current, data.now || now)) {
            scheduleNextQuotaAutoProbe(current.index, data.now || now);
            void probeQuota(current.index, true);
          }
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        document.getElementById('storage-path').textContent = 'Failed to load state: ' + message;
        document.getElementById('recommendation').textContent = 'Unavailable';
        document.getElementById('runtime-stats').innerHTML = '<div class="glass-panel rounded-xl p-4"><div class="text-[10px] uppercase tracking-widest text-on-surface-variant mb-2">Error</div><div class="text-sm text-error">' + message + '</div></div>';
        document.getElementById('sidebar-runtime-bars').innerHTML = renderSidebarRuntimeBars(null);
        document.getElementById('accounts').innerHTML = '<div class="text-on-surface-variant text-sm">Dashboard failed to load account state. Check container logs or refresh after the server is ready.</div>';
        renderQuotaGallery(null);
        renderSecondaryPanels(null);
        updateQuotaTimezoneNote();
        updateQuotaRefreshCountdown();
        updateQuotaBulkRefreshButton();
      }
    }

    async function probeQuota(index, silent = false) {
      if (state.quotaLoading) return;
      state.quotaLoading = true;
      state.quotaLoadingIndex = index;
      scheduleNextQuotaAutoProbe(index);
      if (!silent) {
        document.getElementById('quota-status').textContent = 'Loading live quota for account ' + String(index + 1) + '...';
      }
      if (state.lastState) {
        renderQuotaGallery(state.lastState);
      }
      updateQuotaRefreshCountdown();
      renderQuotaPanel();
      try {
        const data = await request('/api/probe/report', { method: 'POST', body: JSON.stringify({ index }) });
        state.quota = data;
        state.quotaIndex = index;
        if (state.lastState && Array.isArray(state.lastState.accounts) && state.lastState.accounts[index]) {
          state.lastState.accounts[index] = {
            ...state.lastState.accounts[index],
            cachedQuota: {
              ...data,
              updatedAt: Date.now(),
              history: state.lastState.accounts[index].cachedQuota && Array.isArray(state.lastState.accounts[index].cachedQuota.history)
                ? state.lastState.accounts[index].cachedQuota.history
                : [],
            },
          };
          renderQuotaGallery(state.lastState);
          renderSecondaryPanels(state.lastState);
        }
        updateQuotaRefreshCountdown();
        if (!silent) showToast('Live quota updated for account ' + String(index + 1), 'success');
      } catch (error) {
        state.quota = null;
        state.quotaIndex = null;
        document.getElementById('quota-status').textContent = error instanceof Error ? error.message : String(error);
        showToast(error instanceof Error ? error.message : String(error), 'error');
      } finally {
        state.quotaLoading = false;
        state.quotaLoadingIndex = null;
        if (state.lastState) {
          renderQuotaGallery(state.lastState);
        }
        updateQuotaRefreshCountdown();
        updateQuotaBulkRefreshButton();
        renderQuotaPanel();
        renderSecondaryPanels(state.lastState);
      }
    }

    async function switchAccount(index) {
      await request('/api/accounts/' + index + '/switch', { method: 'POST', body: '{}' });
      showToast('Switched to account ' + String(index + 1), 'success');
      await loadState();
    }

    async function toggleAccount(index) {
      await request('/api/accounts/' + index + '/toggle', { method: 'POST', body: '{}' });
      showToast('Updated account ' + String(index + 1), 'success');
      await loadState();
    }

    async function deleteAccount(index) {
      if (!confirm('Delete this account?')) return;
      await request('/api/accounts/' + index, { method: 'DELETE' });
      showToast('Deleted account ' + String(index + 1), 'success');
      await loadState();
    }

    async function startLogin() {
      if (state.loginId) {
        document.getElementById('login-status').textContent = 'Login already in progress. Finish the browser approval or wait for timeout.';
        return;
      }
      const popup = prepareLoginPopup();
      try {
        const data = await request('/api/login/start', { method: 'POST', body: '{}' });
        state.loginId = data.id;
        state.oauthUrl = data.oauthUrl || null;
        document.getElementById('login-status').textContent = data.message;
        document.getElementById('login-phase-chip').textContent = 'PENDING';
        document.getElementById('add-account').disabled = true;
        document.getElementById('fab-add-account').disabled = true;
        updateLoginLink();
        if (state.oauthUrl) {
          const popupOpened = bindLoginPopup(state.oauthUrl);
          if (!popupOpened) {
            document.getElementById('login-status').textContent = 'OAuth link ready. Browser popup was blocked; use Open login page or Copy link.';
          }
        }
        showToast('OAuth flow started', 'info');
        if (state.loginPoll) window.clearInterval(state.loginPoll);
        state.loginPoll = window.setInterval(checkLogin, 1500);
      } catch (error) {
        if (popup && !state.loginPopupBound && !popup.closed) {
          popup.close();
        }
        resetLoginPopupState();
        state.oauthUrl = null;
        document.getElementById('login-phase-chip').textContent = 'FAILED';
        document.getElementById('login-status').textContent = error instanceof Error ? error.message : String(error);
        updateLoginLink();
        showToast(error instanceof Error ? error.message : String(error), 'error');
      }
    }

    async function runAction(name) {
      if (state.actionInFlight) return;
      state.actionInFlight = true;
      document.getElementById('action-status').textContent = 'Running ' + name + '...';
      document.getElementById('action-output').textContent = 'Working...';
      try {
        const data = await request('/api/actions/' + name, { method: 'POST', body: '{}' });
        const sections = [];
        if (data.command) sections.push('$ ' + data.command);
        if (data.stdout) sections.push(String(data.stdout).trim());
        if (data.stderr) sections.push('[stderr]\\n' + String(data.stderr).trim());
        if (!data.stdout && !data.stderr) sections.push('(no output)');
        document.getElementById('action-status').textContent = 'Completed ' + name + ' with exit code ' + String(data.exitCode);
        document.getElementById('action-output').textContent = sections.join('\\n\\n');
        showToast(name + ' finished with exit code ' + String(data.exitCode), data.exitCode === 0 ? 'success' : 'error');
      } catch (error) {
        document.getElementById('action-status').textContent = 'Failed ' + name;
        document.getElementById('action-output').textContent = error instanceof Error ? error.message : String(error);
        showToast(error instanceof Error ? error.message : String(error), 'error');
      } finally {
        state.actionInFlight = false;
        await loadState();
      }
    }

    async function checkLogin() {
      if (!state.loginId) return;
      const data = await request('/api/login/' + state.loginId);
      state.oauthUrl = data.oauthUrl || state.oauthUrl;
      document.getElementById('login-status').textContent = data.message;
      document.getElementById('login-phase-chip').textContent = String(data.status || 'pending').toUpperCase();
      updateLoginLink();
      if (state.oauthUrl) {
        bindLoginPopup(state.oauthUrl);
      }
      if (data.status === 'completed' || data.status === 'failed') {
        window.clearInterval(state.loginPoll);
        state.loginPoll = null;
        state.loginId = null;
        state.oauthUrl = null;
        document.getElementById('add-account').disabled = false;
        document.getElementById('fab-add-account').disabled = false;
        resetLoginPopupState();
        updateLoginLink();
        showToast(data.status === 'completed' ? 'Login completed successfully' : 'Login failed', data.status === 'completed' ? 'success' : 'error');
        await loadState();
      }
    }

    function updateLoginLink() {
      const wrap = document.getElementById('login-link-wrap');
      const link = document.getElementById('login-link');
      if (state.oauthUrl) {
        wrap.style.display = 'flex';
        link.href = state.oauthUrl;
      } else {
        wrap.style.display = 'none';
        link.href = '#';
      }
    }

    async function exportBackup() {
      const payload = await request('/api/backup/export');
      const blob = new Blob([JSON.stringify(payload, null, 2) + '\\n'], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = payload.fileName || 'codex-multi-auth-backup.json';
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      showToast('Backup exported', 'success');
    }

    async function importBackupFile(file) {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const result = await request('/api/backup/import', { method: 'POST', body: JSON.stringify(parsed) });
      showToast('Backup imported: ' + String(result.accountsCount) + ' accounts', 'success');
      await loadState();
    }

    document.getElementById('refresh').addEventListener('click', () => { void loadState(); });
    document.getElementById('add-account').addEventListener('click', () => { void startLogin(); });
    document.getElementById('fab-add-account').addEventListener('click', () => { void startLogin(); });
    document.getElementById('quota-mode-paged').addEventListener('click', () => {
      state.quotaGalleryMode = 'paged';
      saveQuotaPreferences();
      renderQuotaGallery(state.lastState);
    });
    document.getElementById('quota-mode-all').addEventListener('click', () => {
      state.quotaGalleryMode = 'all';
      saveQuotaPreferences();
      renderQuotaGallery(state.lastState);
    });
    document.getElementById('quota-filter-all').addEventListener('click', () => {
      state.quotaGalleryFilter = 'all';
      saveQuotaPreferences();
      renderQuotaGallery(state.lastState);
    });
    document.getElementById('quota-filter-low').addEventListener('click', () => {
      state.quotaGalleryFilter = 'low';
      saveQuotaPreferences();
      renderQuotaGallery(state.lastState);
    });
    document.getElementById('refresh-visible-quotas').addEventListener('click', async () => {
      const data = state.lastState;
      const accounts = getQuotaGalleryAccounts(data);
      if (!accounts.length) {
        showToast('No visible quota cards to refresh', 'info');
        return;
      }
      const staleAccounts = accounts.filter((account) => isQuotaCacheStale(account));
      if (!staleAccounts.length) {
        showToast('Visible quota cards are still fresh', 'info');
        return;
      }
      state.quotaBulkRefreshing = true;
      updateQuotaRefreshCountdown();
      updateQuotaBulkRefreshButton();
      try {
        for (const account of staleAccounts) {
          await probeQuota(account.index, true);
        }
      } finally {
        state.quotaBulkRefreshing = false;
        updateQuotaRefreshCountdown();
        updateQuotaBulkRefreshButton();
      }
      showToast(String(staleAccounts.length) + ' stale quota card' + (staleAccounts.length === 1 ? '' : 's') + ' refreshed', 'success');
    });
    document.getElementById('sidebar-toggle').addEventListener('click', () => {
      document.body.classList.toggle('sidebar-collapsed');
      const icon = document.querySelector('#sidebar-toggle .material-symbols-outlined');
      if (icon) {
        icon.textContent = document.body.classList.contains('sidebar-collapsed') ? 'left_panel_open' : 'left_panel_close';
      }
    });
    document.getElementById('accounts-view-grid').addEventListener('click', () => {
      state.accountView = 'grid';
      document.getElementById('accounts-view-grid').className = 'px-4 py-2 rounded-lg bg-primary-container text-[#00363a] text-xs uppercase tracking-widest font-headline';
      document.getElementById('accounts-view-table').className = 'px-4 py-2 rounded-lg bg-surface-container-high text-slate-200 text-xs uppercase tracking-widest font-headline';
      renderSecondaryPanels(state.lastState);
    });
    document.getElementById('accounts-view-table').addEventListener('click', () => {
      state.accountView = 'table';
      document.getElementById('accounts-view-table').className = 'px-4 py-2 rounded-lg bg-primary-container text-[#00363a] text-xs uppercase tracking-widest font-headline';
      document.getElementById('accounts-view-grid').className = 'px-4 py-2 rounded-lg bg-surface-container-high text-slate-200 text-xs uppercase tracking-widest font-headline';
      renderSecondaryPanels(state.lastState);
    });
    document.getElementById('accounts-refresh').addEventListener('click', () => { void loadState(); });
    document.getElementById('switch-recommended').addEventListener('click', async (event) => {
      const target = event.currentTarget;
      const index = Number.parseInt(target.dataset.index || '', 10);
      if (!Number.isInteger(index)) return;
      await switchAccount(index);
    });
    document.querySelectorAll('.sidebar-link').forEach((link) => {
      link.addEventListener('click', () => { setActivePanel(link.dataset.section || 'dashboard'); });
    });
    document.querySelectorAll('.topnav-link').forEach((link) => {
      link.addEventListener('click', () => { setActivePanel(link.dataset.section || 'dashboard'); });
    });
    let shortcutPrefix = '';
    window.addEventListener('keydown', (event) => {
      const target = event.target;
      const tag = target && target.tagName ? String(target.tagName).toLowerCase() : '';
      if (tag === 'input' || tag === 'select' || tag === 'textarea') return;
      if (event.key === 'g') {
        shortcutPrefix = 'g';
        window.setTimeout(() => { shortcutPrefix = ''; }, 800);
        return;
      }
      if (shortcutPrefix === 'g') {
        if (event.key === 'd') setActivePanel('dashboard');
        if (event.key === 'a') setActivePanel('accounts');
        if (event.key === 'q') setActivePanel('quotas');
        if (event.key === 's') setActivePanel('settings');
        if (event.key === 'x') setActivePanel('security');
        shortcutPrefix = '';
        return;
      }
      if (event.key === 'r') {
        void loadState();
      }
      if (event.key === 'l') {
        void startLogin();
      }
      if (event.key === 'Escape') {
        closeAccountModal();
        document.getElementById('activity-drawer').classList.add('hidden');
      }
    });
    document.getElementById('account-filter').addEventListener('change', (event) => {
      state.accountFilter = event.target.value || 'all';
      renderSecondaryPanels(state.lastState);
    });
    document.getElementById('account-sort').addEventListener('change', (event) => {
      state.accountSort = event.target.value || 'index';
      renderSecondaryPanels(state.lastState);
    });
    document.getElementById('account-search').addEventListener('input', (event) => {
      state.accountSearch = event.target.value || '';
      renderSecondaryPanels(state.lastState);
    });
    document.getElementById('account-modal-close').addEventListener('click', () => { closeAccountModal(); });
    document.getElementById('account-modal').addEventListener('click', (event) => {
      if (event.target === event.currentTarget) closeAccountModal();
    });
    document.getElementById('export-backup').addEventListener('click', async () => {
      try {
        await exportBackup();
      } catch (error) {
        showToast(error instanceof Error ? error.message : String(error), 'error');
      }
    });
    document.getElementById('import-backup-input').addEventListener('change', async (event) => {
      const input = event.target;
      const file = input.files && input.files[0] ? input.files[0] : null;
      if (!file) return;
      try {
        await importBackupFile(file);
      } catch (error) {
        showToast(error instanceof Error ? error.message : String(error), 'error');
      } finally {
        input.value = '';
      }
    });
    document.getElementById('save-settings').addEventListener('click', async () => {
      try {
        await saveSettingsFromUi();
      } catch (error) {
        showToast(error instanceof Error ? error.message : String(error), 'error');
      }
    });
    document.getElementById('activity-close').addEventListener('click', () => {
      document.getElementById('activity-drawer').classList.add('hidden');
    });
    document.getElementById('action-status').addEventListener('click', async () => {
      document.getElementById('activity-drawer').classList.remove('hidden');
      try {
        await loadActivityLog();
      } catch (error) {
        showToast(error instanceof Error ? error.message : String(error), 'error');
      }
    });
    document.getElementById('copy-login-link').addEventListener('click', async () => {
      if (!state.oauthUrl) return;
      try {
        await navigator.clipboard.writeText(state.oauthUrl);
        document.getElementById('login-status').textContent = 'OAuth link copied to clipboard.';
        showToast('OAuth link copied', 'success');
      } catch {
        document.getElementById('login-status').textContent = 'Could not copy automatically. Use the login link directly.';
        showToast('Could not copy login link', 'error');
      }
    });
    window.addEventListener('focus', () => {
      if (state.loginId) {
        void checkLogin();
      }
      void loadState();
    });
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') {
        if (state.loginId) {
          void checkLogin();
        }
        void loadState();
      }
    });
    setActivePanel('dashboard');
    syncQuotaControls();
    renderQuotaPanel();
    updateQuotaTimezoneNote();
    updateQuotaRefreshCountdown();
    updateQuotaBulkRefreshButton();
    void loadState();
    window.setInterval(() => { void loadState(); }, 5000);
    window.setInterval(() => { updateQuotaRefreshCountdown(); }, 1000);
    window.addEventListener('error', (event) => {
      const message = event && event.message ? String(event.message) : 'Unknown browser error';
      document.getElementById('action-status').textContent = 'Browser error';
      document.getElementById('action-output').textContent = message;
    });
  </script>
</body>
</html>`;
}

export async function runWebDashboardCommand(args: string[]): Promise<number> {
	const parsed = parseWebArgs(args);
	if (!parsed.ok) {
		if (parsed.help) {
			printWebUsage();
			return 0;
		}
		console.error(parsed.message ?? "Invalid web dashboard arguments");
		printWebUsage();
		return 1;
	}

	const operations = new Map<string, LoginOperation>();
	const handleRequest = async (
		request: http.IncomingMessage,
		response: http.ServerResponse,
	): Promise<void> => {
		try {
			const url = new URL(
				request.url ?? "/",
				`http://${parsed.options.host}:${parsed.options.port}`,
			);

			if (request.method === "GET" && url.pathname === "/") {
				sendHtml(response, renderPage());
				return;
			}

			if (request.method === "GET" && url.pathname === "/favicon.ico") {
				response.statusCode = 204;
				response.end();
				return;
			}

			if (request.method === "GET" && url.pathname === "/api/state") {
				sendJson(response, 200, await buildStatePayload());
				return;
			}

			if (request.method === "GET" && url.pathname === "/api/settings") {
				sendJson(response, 200, await loadDashboardDisplaySettings());
				return;
			}

			if (request.method === "POST" && url.pathname === "/api/settings") {
				const body = await readJsonBody(request);
				await saveDashboardDisplaySettings(
					body as unknown as DashboardDisplaySettings,
				);
				sendJson(response, 200, { ok: true });
				return;
			}

			if (request.method === "GET" && url.pathname === "/api/activity") {
				sendJson(response, 200, {
					path: getAuditLogPath(),
					entries: await loadRecentActivityEntries(60),
				});
				return;
			}

			if (request.method === "GET" && url.pathname === "/api/backup/export") {
				const storage = await loadAccounts();
				const quotaCache = await loadQuotaCache();
				const exportedAt = new Date().toISOString();
				sendJson(response, 200, {
					version: 1,
					exportedAt,
					fileName: `codex-multi-auth-backup-${exportedAt.slice(0, 19).replace(/[:T]/g, "-")}.json`,
					storage,
					quotaCache,
				});
				return;
			}

			if (request.method === "POST" && url.pathname === "/api/backup/import") {
				const body = await readJsonBody(request);
				const storageValue = body.storage;
				const quotaCacheValue = body.quotaCache;
				if (
					!storageValue ||
					typeof storageValue !== "object" ||
					Array.isArray(storageValue)
				) {
					sendJson(response, 400, {
						error: "Backup is missing a valid storage payload",
					});
					return;
				}
				await saveAccounts(storageValue as AccountStorageV3);
				if (
					quotaCacheValue &&
					typeof quotaCacheValue === "object" &&
					!Array.isArray(quotaCacheValue)
				) {
					await saveQuotaCache(quotaCacheValue as QuotaCacheData);
				}
				const imported = await loadAccounts();
				sendJson(response, 200, {
					ok: true,
					accountsCount: imported?.accounts.length ?? 0,
				});
				return;
			}

			if (request.method === "POST" && url.pathname === "/api/login/start") {
				const existing = findPendingLoginOperation(operations);
				if (existing) {
					existing.updatedAt = Date.now();
					existing.message = existing.oauthUrl
						? "Login already in progress. Continue in the opened tab or use the copy link below."
						: "Login already in progress. Wait for the current OAuth flow to finish.";
					sendJson(response, 200, existing);
					return;
				}
				const flow = await createAuthorizationFlow({
					forceNewLogin: false,
				});
				const serverInfo = await startLocalOAuthServer({
					state: flow.state,
				});
				if (!serverInfo.ready) {
					serverInfo.close();
					sendJson(response, 503, {
						error: `OAuth callback server could not bind ${REDIRECT_URI}. Free port 1455 and retry.`,
					});
					return;
				}

				const id = randomUUID();
				const operation = createPendingLoginOperation(id, flow.url);
				operations.set(id, operation);
				sendJson(response, 200, operation);

				void (async () => {
					try {
						const result = await serverInfo.waitForCode(flow.state);
						if (!result?.code) {
							operation.status = "failed";
							operation.updatedAt = Date.now();
							operation.message = "OAuth callback timed out or was cancelled.";
							return;
						}

						const tokens = await exchangeAuthorizationCode(
							result.code,
							flow.pkce.verifier,
							REDIRECT_URI,
						);
						if (tokens.type !== "success") {
							operation.status = "failed";
							operation.updatedAt = Date.now();
							operation.message =
								tokens.message ?? tokens.reason ?? "OAuth exchange failed";
							return;
						}

						await persistNewLogin(tokens);
						operation.status = "completed";
						operation.updatedAt = Date.now();
						operation.accountEmail = extractAccountEmail(
							tokens.access,
							tokens.idToken,
						);
						operation.message = `Login complete${operation.accountEmail ? ` for ${operation.accountEmail}` : ""}.`;
					} catch (error) {
						operation.status = "failed";
						operation.updatedAt = Date.now();
						operation.message =
							error instanceof Error ? error.message : String(error);
					} finally {
						serverInfo.close();
					}
				})();
				return;
			}

			if (request.method === "GET" && url.pathname.startsWith("/api/login/")) {
				const id = url.pathname.slice("/api/login/".length);
				const operation = operations.get(id);
				if (!operation) {
					notFound(response);
					return;
				}
				sendJson(response, 200, operation);
				return;
			}

			const actionMatch = url.pathname.match(
				/^\/api\/actions\/(check|forecast|report|fix|doctor)$/,
			);
			if (request.method === "POST" && actionMatch) {
				const action = actionMatch[1] as WebActionName;
				const args = getWebActionArgs(action);
				const result = await runCliCommand(args);
				sendJson(response, 200, {
					action,
					command: ["codex", "auth", ...args].join(" "),
					exitCode: result.exitCode,
					stdout: result.stdout,
					stderr: result.stderr,
				});
				return;
			}

			const accountMatch = url.pathname.match(
				/^\/api\/accounts\/(\d+)(?:\/(switch|toggle))?$/,
			);
			if (accountMatch) {
				const index = Number.parseInt(accountMatch[1] ?? "", 10);
				if (!Number.isInteger(index) || index < 0) {
					sendJson(response, 400, { error: "Invalid account index" });
					return;
				}

				if (request.method === "POST" && accountMatch[2] === "switch") {
					await switchAccount(index);
					sendJson(response, 200, { ok: true });
					return;
				}

				if (request.method === "POST" && accountMatch[2] === "toggle") {
					const enabled = await toggleAccount(index);
					sendJson(response, 200, { ok: true, enabled });
					return;
				}

				if (request.method === "DELETE" && !accountMatch[2]) {
					await deleteAccount(index);
					sendJson(response, 200, { ok: true });
					return;
				}
			}

			if (request.method === "POST" && url.pathname === "/api/probe/report") {
				const body = await readJsonBody(request);
				const index = typeof body.index === "number" ? body.index : null;
				if (index === null) {
					sendJson(response, 400, { error: "Missing account index" });
					return;
				}
				const storage = await loadAccounts();
				const account = storage?.accounts[index];
				if (!account) {
					sendJson(response, 404, { error: "Account not found" });
					return;
				}
				const now = Date.now();
				let activeAccount: AccountMetadataV3 = account;
				if (!hasUsableAccessToken(account, now)) {
					const refreshed = await queuedRefresh(account.refreshToken);
					if (refreshed.type !== "success") {
						sendJson(response, 502, {
							error: refreshed.message ?? refreshed.reason ?? "Refresh failed",
						});
						return;
					}
					activeAccount = {
						...account,
						accessToken: refreshed.access,
						refreshToken: refreshed.refresh,
						expiresAt: refreshed.expires,
					};
				}
				const snapshot = await fetchCodexQuotaSnapshot({
					accountId: activeAccount.accountId ?? "",
					accessToken: activeAccount.accessToken ?? "",
					model: "gpt-5-codex",
				});
				await persistQuotaSnapshotForAccount(activeAccount, snapshot);
				sendJson(response, 200, snapshot);
				return;
			}

			notFound(response);
		} catch (error) {
			sendJson(response, 500, {
				error: error instanceof Error ? error.message : String(error),
			});
		}
	};
	const server = http.createServer((request, response) => {
		void handleRequest(request, response);
	});

	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(parsed.options.port, parsed.options.host, () => resolve());
	});

	const url = `http://${parsed.options.host}:${parsed.options.port}`;
	console.log(`Web dashboard running at ${url}`);
	console.log("Press Ctrl+C to stop.");
	if (parsed.options.open) {
		openBrowserUrl(url);
	}

	await new Promise<void>((resolve) => {
		const shutdown = () => {
			server.close(() => resolve());
		};
		process.once("SIGINT", shutdown);
		process.once("SIGTERM", shutdown);
	});

	return 0;
}

const __testOnly = {
	createPendingLoginOperation,
	renderPage,
};

export { __testOnly };

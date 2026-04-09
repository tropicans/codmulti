import { describe, expect, it } from "vitest";

import { __testOnly } from "../lib/codex-manager/commands/web.js";

describe("web dashboard login flow", () => {
	it("creates pending login operations with an immediate oauth url", () => {
		const operation = __testOnly.createPendingLoginOperation(
			"login-1",
			"https://example.com/oauth",
			123,
		);

		expect(operation).toEqual({
			id: "login-1",
			status: "pending",
			startedAt: 123,
			updatedAt: 123,
			oauthUrl: "https://example.com/oauth",
			message:
				"OAuth link ready. Continue in the opened tab or use the copy link below.",
		});
	});

	it("renders client login fallback that prepares a popup before async login starts", () => {
		const page = __testOnly.renderPage();

		expect(page).toContain("const popup = window.open('', '_blank');");
		expect(page).toContain(
			"OAuth link ready. Browser popup was blocked; use Open login page or Copy link.",
		);
		expect(page).toContain(
			"document.getElementById('copy-login-link').addEventListener('click'",
		);
	});
});

describe("web dashboard quota auto refresh", () => {
	it("renders TTL-aware auto-probe guards instead of probing on every poll", () => {
		const page = __testOnly.renderPage();

		expect(page).toContain("function getQuotaCacheTtlMs()");
		expect(page).toContain(
			"function isQuotaCacheStale(account, now = Date.now())",
		);
		expect(page).toContain(
			"function shouldAutoProbeQuota(account, now = Date.now())",
		);
		expect(page).toContain(
			"if (current && shouldAutoProbeQuota(current, data.now || now)) {",
		);
		expect(page).toContain("state.quotaAutoProbeAt = {};");
		expect(page).toContain("scheduleNextQuotaAutoProbe(index);");
		expect(page).toContain(
			"const staleAccounts = accounts.filter((account) => isQuotaCacheStale(account));",
		);
		expect(page).toContain("Visible quota cards are still fresh");
		expect(page).not.toContain(
			"if (state.quotaIndex === null && data.accounts && data.accounts.length)",
		);
	});

	it("keeps quota settings surfaced in the web editor", () => {
		const page = __testOnly.renderPage();

		expect(page).toContain("Auto fetch limits");
		expect(page).toContain("Quota cache TTL (ms)");
		expect(page).toContain('id="quota-timezone-note"');
		expect(page).toContain('id="quota-refresh-countdown"');
		expect(page).toContain("updateQuotaBulkRefreshButton");
		expect(page).toContain("codexQuotaPrefs");
		expect(page).toContain("syncQuotaControls");
		expect(page).toContain("Asia/Jakarta");
		expect(page).toContain("WIB");
	});

	it("shows the quota gallery first and defaults to show all", () => {
		const page = __testOnly.renderPage();

		expect(page).toContain("header-status-strip");
		expect(page).toContain("Storage");
		expect(page).toContain("Recommendation");
		expect(page).toContain("Login");
		expect(page).toContain('id="quota-summary-strip"');
		expect(page).toContain('id="quota-mode-all" class="active"');
		expect(page).toContain('id="quota-filter-all" class="active"');
		expect(page).toContain("Low quota only");
		expect(page).toContain("Refresh stale quotas");
	});

	it("renders explicit manual quota refresh actions per account", () => {
		const page = __testOnly.renderPage();

		expect(page).toContain('onclick="probeQuota(');
		expect(page).toContain('onclick="switchAccount(');
		expect(page).toContain("quota-set-current-btn");
		expect(page).toContain("quota-refresh-icon");
		expect(page).toContain("Set current");
		expect(page).toContain("Refresh quota");
		expect(page).toContain("Refreshing...");
		expect(page).toContain("reset ");
		expect(page).toContain("Updated ");
		expect(page).toContain("quota-updated-meta");
		expect(page).toContain("quota-status-badge");
		expect(page).toContain("quota-status-critical");
		expect(page).toContain("quota-status-fresh");
		expect(page).toContain(
			"Fresh = cached quota is still within the configured TTL.",
		);
		expect(page).toContain(
			"Critical = lowest remaining quota is at or below 25%.",
		);
		expect(page).toContain("quota-hero-card.critical");
		expect(page).toContain("quota-row-label");
		expect(page).toContain("quota-current-badge");
	});
});

describe("web dashboard add account entry points", () => {
	it("keeps a single primary add-account action per viewport", () => {
		const page = __testOnly.renderPage();

		expect(page).toContain('id="add-account" class="desktop-only-action');
		expect(page).toContain('id="fab-add-account" class="mobile-only-action');
		expect(page).not.toContain('id="add-account-inline"');
		expect(page).not.toContain('id="add-account-sidebar"');
		expect(page).not.toContain('id="mobile-add-account"');
	});
});

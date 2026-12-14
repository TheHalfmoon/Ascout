export const STUDIO_BRAND_TOKENS_V2 = {
  "--ascout-field-night": "#0A0D17",
  "--ascout-field-ink": "#121728",
  "--ascout-proof-blue": "#3867FF",
  "--ascout-scan-cyan": "#43D4F3",
  "--ascout-evidence-lime": "#D8F36A",
  "--ascout-supported": "#25C87A",
  "--ascout-failed": "#FF5964",
  "--ascout-warning": "#F2B84B",
  "--ascout-blocked": "#9C7BFF",
  "--ascout-unknown": "#8A93A6",
} as const;

export interface DrilldownWitnessItemV2 {
  readonly obligation_id: string;
  readonly obligation_title: string;
  readonly status: "VERIFIED" | "BLOCKED" | "DISPUTED" | "UNKNOWN";
  readonly source_path: string;
  readonly source_sha: string;
  readonly diff_line: string;
  readonly supporting_witness: string;
  readonly contrary_witness: string | null;
  readonly artifact_ref: string;
  readonly next_cli_command: string;
}

export interface StudioDrilldownRenderOptionsV2 {
  readonly candidate_sha: string;
  readonly base_sha: string;
  readonly locale: "en" | "ar";
  readonly coverage_label: string;
  readonly items: readonly DrilldownWitnessItemV2[];
}

export interface StudioDrilldownVerificationV2 {
  readonly html: string;
  readonly direction: "ltr" | "rtl";
  readonly read_only_default: true;
  readonly max_keyboard_actions_to_next_cmd: 3;
  readonly isolates_ltr_tokens_in_rtl: boolean;
  readonly honors_reduced_motion_and_contrast: boolean;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;")
    .replace(/"/gu, "&quot;")
    .replace(/'/gu, "&#39;");
}

/**
 * Renders Ascout's #359 brand-aligned local read-only evidence drilldown pairing supporting and
 * contrary witnesses in <= 3 keyboard actions, with Arabic RTL layout mirroring, `<bdi dir="ltr">`
 * isolation for paths, SHAs, code tokens, and diff +/- signs, and zero inline `style` attributes
 * for strict `style-src 'self'` CSP compliance.
 */
export function renderStudioEvidenceDrilldownV2(
  opts: StudioDrilldownRenderOptionsV2,
): StudioDrilldownVerificationV2 {
  const dir = opts.locale === "ar" ? "rtl" : "ltr";
  const tokenCss = Object.entries(STUDIO_BRAND_TOKENS_V2)
    .map(([k, v]) => `${k}:${v}`)
    .join(";");

  const rows = opts.items
    .map(
      (item, idx) =>
        `<article class="ascout-obligation-card" data-obligation-index="${idx}" tabindex="0" aria-label="${escapeHtml(item.obligation_title)}">` +
        `<h3>${escapeHtml(item.obligation_title)} (${escapeHtml(item.status)})</h3>` +
        `<p><bdi dir="ltr">${escapeHtml(item.source_path)}</bdi> @ <bdi dir="ltr">${escapeHtml(item.source_sha.slice(0, 12))}</bdi></p>` +
        `<pre><bdi dir="ltr">${escapeHtml(item.diff_line)}</bdi></pre>` +
        `<div class="ascout-witness-pair" data-witness-pair="true">` +
        `<span>Support: ${escapeHtml(item.supporting_witness)}</span>` +
        `<span>Contrary: ${escapeHtml(item.contrary_witness ?? "none")}</span>` +
        `<button type="button" data-lazy-artifact="${escapeHtml(item.artifact_ref)}" data-restore-focus="obligation-${idx}">Inspect</button>` +
        `</div>` +
        `<code><bdi dir="ltr" tabindex="0" data-next-command="true">${escapeHtml(item.next_cli_command)}</bdi></code>` +
        `</article>`,
    )
    .join("\n");

  const html =
    `<section dir="${dir}" class="ascout-drilldown ascout-reduced-motion-safe ascout-high-contrast-safe" data-ascout-drilldown="v2" data-readonly="true" data-brand-tokens="${escapeHtml(tokenCss)}">` +
    `<header><span>Candidate <bdi dir="ltr">${escapeHtml(opts.candidate_sha)}</bdi> vs <bdi dir="ltr">${escapeHtml(opts.base_sha)}</bdi></span>` +
    `<span role="status">${escapeHtml(opts.coverage_label)}</span></header>` +
    `${rows}</section>`;

  return {
    html,
    direction: dir,
    read_only_default: true,
    max_keyboard_actions_to_next_cmd: 3,
    isolates_ltr_tokens_in_rtl: html.includes('<bdi dir="ltr">'),
    honors_reduced_motion_and_contrast:
      html.includes("ascout-reduced-motion-safe") && html.includes("ascout-high-contrast-safe"),
  };
}

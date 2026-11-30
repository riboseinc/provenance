import type { AppConfig } from "../config";
import type { GitHubRelease } from "../github";
import type {
  AttestationVerification,
  DockerHubChannel,
  LifecycleEvaluation,
  OpenVexDocument,
  PublicAttributionRecord,
  ReleaseVerifyCommands,
  SbomDocument,
  SupportWindowEvaluation,
  VulnerabilityReport,
} from "../kernel/types";
import { buildVerifyCommands, channelMatchesTag } from "../kernel/verify";
import { esc, renderLayout } from "./layout";

export type ReleaseViewModel = {
  repo: string;
  tag: string;
  release: GitHubRelease;
  lifecycle?: LifecycleEvaluation;
  supportWindow?: SupportWindowEvaluation;
  sboms: SbomDocument[];
  openvex?: OpenVexDocument;
  noticeText?: string;
  attestation?: AttestationVerification;
  vulnerabilities: VulnerabilityReport;
  attributions: PublicAttributionRecord[];
  lastRescannedAt?: string;
};

function supportBadge(window?: SupportWindowEvaluation): string {
  if (!window) return `<span class="badge badge-neutral">No support window declared</span>`;
  if (window.status === "active") {
    return `<span class="badge badge-ok">Active (${window.daysRemaining}d remaining)</span>`;
  }
  if (window.status === "expiring") {
    return `<span class="badge badge-warn">Expiring (${window.daysRemaining}d remaining)</span>`;
  }
  return `<span class="badge badge-err">End of Life</span>`;
}

function vulnBadge(report: VulnerabilityReport): string {
  if (report.status === "clean") {
    return `<span class="badge badge-ok">Clean (0 advisories)</span>`;
  }
  return `<span class="badge badge-err">Affected (${report.advisories.length} advisories)</span>`;
}

function attestationBadge(att?: AttestationVerification): string {
  if (!att) return `<span class="badge badge-neutral">Unavailable</span>`;
  if (att.status === "attested") return `<span class="badge badge-ok">Sigstore Attested</span>`;
  if (att.status === "skipped-private-repo") {
    return `<span class="badge badge-warn">Skipped (Private Repo)</span>`;
  }
  return `<span class="badge badge-neutral">Disabled</span>`;
}

type MergedComponent = {
  name: string;
  version: string;
  purl?: string;
  supplier?: string;
  licenses: string[];
  hashDisplay: string;
  isRoot: boolean;
  formats: string[];
};

/**
 * Merge component inventories across every attached SBOM document so the page
 * presents one dual-SBOM-derived inventory rather than only the first document.
 */
function mergeDualSbomComponents(sboms: SbomDocument[]): MergedComponent[] {
  const byKey = new Map<string, MergedComponent>();
  for (const sbom of sboms) {
    for (const c of sbom.components) {
      const key = c.purl ?? `${c.name}@${c.version}`;
      const existing = byKey.get(key);
      const hash = c.hashes[0]
        ? `${c.hashes[0].algorithm}: ${c.hashes[0].value.slice(0, 16)}…`
        : "—";
      if (!existing) {
        byKey.set(key, {
          name: c.name,
          version: c.version,
          purl: c.purl,
          supplier: c.supplier,
          licenses: [...c.licenses],
          hashDisplay: hash,
          isRoot: Boolean(c.isRoot),
          formats: [sbom.format],
        });
        continue;
      }
      if (!existing.formats.includes(sbom.format)) existing.formats.push(sbom.format);
      for (const lic of c.licenses) {
        if (!existing.licenses.includes(lic)) existing.licenses.push(lic);
      }
      if (!existing.supplier && c.supplier) existing.supplier = c.supplier;
      if (existing.hashDisplay === "—" && hash !== "—") existing.hashDisplay = hash;
      existing.isRoot = existing.isRoot || Boolean(c.isRoot);
    }
  }
  return [...byKey.values()];
}

function resolveVerifyCommands(vm: ReleaseViewModel, config: AppConfig): ReleaseVerifyCommands {
  const metadataNames = new Set(["lifecycle.json", "NOTICE", "openvex.json", "SHA256SUMS.txt"]);
  const artifactNames = vm.release.assets
    .filter(
      (a) =>
        !a.name.endsWith(".spdx.json") &&
        !a.name.endsWith(".cdx.json") &&
        !metadataNames.has(a.name),
    )
    .map((a) => a.name);

  const pkg = config.catalog.find((p) => p.repo === vm.repo);
  const imageChannel = pkg?.channels?.find(
    (ch): ch is DockerHubChannel =>
      ch.kind === "docker-hub" && channelMatchesTag(ch, vm.tag),
  );

  return buildVerifyCommands({
    repository: vm.repo,
    releaseTag: vm.tag,
    artifactNames,
    imageChannel,
  });
}

function vexBadge(status: string): string {
  if (status === "not_affected" || status === "fixed") {
    return `<span class="badge badge-ok">${esc(status)}</span>`;
  }
  if (status === "under_investigation") {
    return `<span class="badge badge-warn">${esc(status)}</span>`;
  }
  return `<span class="badge badge-err">${esc(status)}</span>`;
}

export function renderReleasePage(vm: ReleaseViewModel, config: AppConfig): string {
  const [owner, repoName] = vm.repo.split("/");
  const pkgHref = `/packages/${encodeURIComponent(owner ?? "")}/${encodeURIComponent(repoName ?? "")}`;

  const mergedComponents = mergeDualSbomComponents(vm.sboms);
  const allLicenses = [...new Set(vm.sboms.flatMap((s) => s.licenses))];

  const componentRows = mergedComponents.map((c) => `
      <tr>
        <td><strong>${esc(c.name)}</strong>${c.isRoot ? ' <span class="badge badge-neutral">root</span>' : ""}</td>
        <td><code>${esc(c.version)}</code></td>
        <td><code>${esc(c.purl ?? "—")}</code></td>
        <td>${esc(c.supplier ?? "—")}</td>
        <td>${esc(c.licenses.join(", ") || "—")}</td>
        <td><code>${esc(c.hashDisplay)}</code></td>
        <td>${c.formats.map((f) => `<span class="badge badge-neutral">${esc(f)}</span>`).join(" ")}</td>
      </tr>
    `);

  const attestationSection = vm.attestation
    ? `
      <p>${attestationBadge(vm.attestation)} &mdash; ${esc(vm.attestation.note)}</p>
    `
    : `<p>No <code>lifecycle.json</code> attestation record was attached to this release.</p>`;

  const vexRows = (vm.openvex?.statements ?? []).map(
    (s) => `
      <tr>
        <td><code>${esc(s.vulnerabilityName)}</code>${s.vulnerabilityAliases.length > 0 ? `<br><small>${s.vulnerabilityAliases.map((a) => `<code>${esc(a)}</code>`).join(", ")}</small>` : ""}</td>
        <td>${vexBadge(s.status)}</td>
        <td>${esc(s.justification ?? "—")}</td>
        <td>${s.products.map((p) => `<code>${esc(p)}</code>`).join("<br>") || "—"}</td>
        <td>${esc(s.statusNotes ?? s.impactStatement ?? s.actionStatement ?? "—")}</td>
      </tr>
    `,
  );

  const vulnRows = vm.vulnerabilities.advisories.map(
    (adv) => `
      <tr>
        <td>${adv.url ? `<a href="${esc(adv.url)}"><code>${esc(adv.id)}</code></a>` : `<code>${esc(adv.id)}</code>`}</td>
        <td><span class="badge badge-err">${esc(adv.severity)}</span></td>
        <td>${esc(adv.source)}</td>
        <td>${esc(adv.summary)}</td>
        <td>${esc(adv.affectedComponents.map((ac) => `${ac.name}@${ac.version}${ac.fixedVersion ? ` (fix: ${ac.fixedVersion})` : ""}`).join(", "))}</td>
      </tr>
    `,
  );

  const attributionRows = vm.attributions.map(
    (a) => `
      <tr>
        <td><a href="${esc(a.prUrl)}">#${esc(a.prNumber)} ${esc(a.prTitle)}</a></td>
        <td><code>@${esc(a.authorLogin)}</code></td>
        <td><span class="badge badge-neutral">${esc(a.instrument)}</span></td>
        <td>${esc(a.attributionStatement)} (<a href="${esc(a.commentUrl)}">public record</a>)</td>
      </tr>
    `,
  );

  const assetLinkNames = new Set(["lifecycle.json", "openvex.json", "NOTICE", "SHA256SUMS.txt"]);
  const sbomAssetLinks = vm.release.assets
    .filter(
      (a) =>
        a.name.endsWith(".spdx.json") ||
        a.name.endsWith(".cdx.json") ||
        assetLinkNames.has(a.name),
    )
    .map((a) => `<li><a href="${esc(a.browser_download_url)}"><code>${esc(a.name)}</code></a></li>`)
    .join("");

  const verify = resolveVerifyCommands(vm, config);
  const verifyIntro = `
    <p>
      The commands below are provided for you to run in your own terminal; this site
      does not execute them and does not claim that any artifact has passed them.
      Each command is filled in with this release's repository, tag, and digest values.
    </p>
  `;
  const ghVerifyBlocks = verify.ghCommands.length
    ? verify.ghCommands
        .map(
          (c) => `
      <h3><code>${esc(c.artifactName)}</code></h3>
      <pre>${esc(c.command)}</pre>
    `,
        )
        .join("")
    : `<p>This release attaches no downloadable artifact that a GitHub attestation command can target.</p>`;
  const imageVerifyBlocks = verify.cosignCommand
    ? `
      <h3>Container image signature (cosign)</h3>
      <p>
        The cosign command below verifies the image <code>${esc(verify.cosignImageRef ?? "")}</code>
        against the GitHub Actions identity of <code>${esc(vm.repo)}</code> using the
        certificate identity regular expression <code>${esc(verify.identityRegexp ?? "")}</code>.
      </p>
      <pre>${esc(verify.cosignCommand)}</pre>
      <h3>Container image digest (Docker Buildx)</h3>
      <p>
        The buildx command below inspects the immutable digest-pinned reference
        <code>${esc(verify.buildxImageRef ?? "")}</code> so you can compare the digest you
        pulled against the digest published for this release.
      </p>
      <pre>${esc(verify.buildxCommand ?? "")}</pre>
    `
    : `<p>This release has no Docker Hub channel coordinate matching tag <code>${esc(vm.tag)}</code>, so this page offers no container image verification commands.</p>`;

  const supportWindowSection = vm.supportWindow
    ? `
      <p>
        The support period for this release ends on <code>${esc(vm.supportWindow.supportUntil)}</code>
        and is classified as <strong>${esc(vm.supportWindow.status)}</strong>
        (${vm.supportWindow.daysRemaining} days remaining as of this page's rendering).
      </p>
      <p>
        This date is read from the structured <code>provenance:support-until</code> property
        ${
          vm.supportWindow.source === "sbom-property"
            ? "carried by the attached SBOM documents."
            : "recorded in the attached <code>lifecycle.json</code> asset."
        }
      </p>
    `
    : `<p>No structured support window is declared for this release.</p>`;

  const openvexSection = vm.openvex
    ? `
      <p>
        The attached <code>openvex.json</code> document (author
        <code>${esc(vm.openvex.author)}</code>, timestamp <code>${esc(vm.openvex.timestamp)}</code>)
        publishes ${vm.openvex.statements.length} vulnerability-exposure statement${vm.openvex.statements.length === 1 ? "" : "s"}
        for this release; the table below reproduces them without independent evaluation.
      </p>
      ${
        vexRows.length === 0
          ? `<p>The attached OpenVEX document contains no statements for this release.</p>`
          : `<table>
              <thead>
                <tr>
                  <th>Vulnerability</th>
                  <th>Status</th>
                  <th>Justification</th>
                  <th>Products</th>
                  <th>Notes</th>
                </tr>
              </thead>
              <tbody>${vexRows.join("")}</tbody>
            </table>`
      }
    `
    : `<p>No <code>openvex.json</code> asset was attached to this release.</p>`;

  const body = `
    <p><a href="/">&larr; Catalog</a> &middot; <a href="${pkgHref}">${esc(vm.repo)}</a></p>
    <h1>${esc(vm.repo)} &mdash; ${esc(vm.tag)}</h1>
    <p class="lead">
      Release provenance record published from <a href="${esc(vm.release.html_url)}">GitHub Release ${esc(vm.tag)}</a>.
    </p>

    <div class="grid">
      <div class="card">
        <div class="card-label">Support Window (CRA Art. 14)</div>
        <div class="card-value">${supportBadge(vm.supportWindow)}</div>
        <div>${vm.supportWindow ? `Supported until <code>${esc(vm.supportWindow.supportUntil)}</code>` : "No support window is declared for this release."}</div>
      </div>
      <div class="card">
        <div class="card-label">Vulnerability Status</div>
        <div class="card-value">${vulnBadge(vm.vulnerabilities)}</div>
        <div>${vm.vulnerabilities.checkedComponents} components were evaluated against OSV and GHSA advisories.</div>
        <div>${
          vm.lastRescannedAt
            ? `This release was last re-scanned at <code>${esc(vm.lastRescannedAt)}</code> against the OSV feed.`
            : "This release has not yet been re-scanned by the nightly OSV job."
        }</div>
      </div>
      <div class="card">
        <div class="card-label">Build Attestation</div>
        <div class="card-value">${attestationBadge(vm.attestation)}</div>
        <div>${vm.attestation ? `Lifecycle record status is ${esc(vm.attestation.status)}.` : "No lifecycle.json record is attached to this release."}</div>
      </div>
      <div class="card">
        <div class="card-label">SBOM Formats</div>
        <div class="card-value">${esc(vm.sboms.map((s) => s.format).join(", ") || "None attached")}</div>
        <div>${mergedComponents.length} normalized components are derived from ${vm.sboms.length} SBOM document${vm.sboms.length === 1 ? "" : "s"}.</div>
      </div>
    </div>

    <section>
      <h2>Support Window</h2>
      ${supportWindowSection}
    </section>

    <section>
      <h2>Build Attestation</h2>
      ${attestationSection}
    </section>

    <section>
      <h2>OpenVEX Attestation</h2>
      ${openvexSection}
    </section>

    <section>
      <h2>Vulnerability Status (OSV / GHSA)</h2>
      ${
        vulnRows.length === 0
          ? `<p>No known OSV or GHSA advisories match the ${esc(vm.vulnerabilities.checkedComponents)} components in this release.</p>`
          : `<table>
              <thead>
                <tr>
                  <th>Advisory</th>
                  <th>Severity</th>
                  <th>Source</th>
                  <th>Summary</th>
                  <th>Affected Components</th>
                </tr>
              </thead>
              <tbody>${vulnRows.join("")}</tbody>
            </table>`
      }
    </section>

    <section>
      <h2>Components (${mergedComponents.length})</h2>
      <p>
        The inventory below merges the component lists of every attached SBOM document,
        so a component present in either format appears exactly once.
      </p>
      ${
        componentRows.length === 0
          ? `<p>No SBOM component inventory was attached to this release.</p>`
          : `<table>
              <thead>
                <tr>
                  <th>Component</th>
                  <th>Version</th>
                  <th>PURL</th>
                  <th>Supplier</th>
                  <th>License</th>
                  <th>Digest</th>
                  <th>SBOM Formats</th>
                </tr>
              </thead>
              <tbody>${componentRows.join("")}</tbody>
            </table>`
      }
    </section>

    <section>
      <h2>Licenses &amp; NOTICE</h2>
      <p>The merged license list across all attached SBOM documents is: ${allLicenses.length > 0 ? allLicenses.map((l) => `<code>${esc(l)}</code>`).join(", ") : "no declared licenses"}.</p>
      ${vm.noticeText ? `<pre>${esc(vm.noticeText)}</pre>` : `<p>No <code>NOTICE</code> asset was attached to this release.</p>`}
    </section>

    <section>
      <h2>Verification Commands</h2>
      ${verifyIntro}
      <h3>GitHub artifact attestations</h3>
      <p>
        Each command below asks the GitHub CLI to verify the named artifact against
        the attestations published for <code>${esc(vm.repo)}</code>.
      </p>
      ${ghVerifyBlocks}
      ${imageVerifyBlocks}
    </section>

    <section>
      <h2>Public Attribution Records</h2>
      <p>Attribution statements are extracted strictly from public merged pull request comments.</p>
      ${
        attributionRows.length === 0
          ? `<p>No public attribution comments were found on recent merged pull requests.</p>`
          : `<table>
              <thead>
                <tr>
                  <th>Pull Request</th>
                  <th>Author</th>
                  <th>Instrument</th>
                  <th>Public Statement</th>
                </tr>
              </thead>
              <tbody>${attributionRows.join("")}</tbody>
            </table>`
      }
    </section>

    ${
      sbomAssetLinks
        ? `<section><h2>Attached Provenance Assets</h2><ul>${sbomAssetLinks}</ul></section>`
        : ""
    }
  `;

  return renderLayout({
    title: `${vm.repo} ${vm.tag}`,
    config,
    body,
  });
}

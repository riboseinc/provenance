import { describe, expect, it } from "vitest";
import type { AppConfig } from "../src/config";
import type { ReleaseViewModel } from "../src/views/release";
import { renderReleasePage } from "../src/views/release";

const config: AppConfig = {
  instanceName: "Acme Provenance",
  instanceHost: "provenance.acme.example",
  policyOrgName: "Acme Software Foundation",
  policySupplierName: "Acme Software Foundation",
  policyPurlNamespace: "acme",
  githubApiBase: "https://api.github.com",
  osvApiBase: "https://api.osv.dev",
  catalog: [],
};

function makeVm(overrides?: Partial<ReleaseViewModel>): ReleaseViewModel {
  return {
    repo: "acme/widget",
    tag: "v1.2.3",
    release: {
      tag_name: "v1.2.3",
      name: "v1.2.3",
      html_url: "https://github.com/acme/widget/releases/tag/v1.2.3",
      published_at: "2026-11-20T12:00:00Z",
      body: "",
      assets: [
        {
          name: "widget-1.2.3.tar.gz",
          browser_download_url: "https://assets.example/widget-1.2.3.tar.gz",
          size: 1024,
        },
      ],
    },
    sboms: [],
    vulnerabilities: { status: "clean", checkedComponents: 0, advisories: [] },
    attributions: [],
    ...overrides,
  };
}

describe("release view support-window prose", () => {
  it("attributes an SBOM-sourced date to the structured provenance:support-until property", () => {
    const html = renderReleasePage(
      makeVm({
        supportWindow: {
          supportUntil: "2028-11-20",
          status: "active",
          daysRemaining: 727,
          craArticle14Compliant: true,
          source: "sbom-property",
        },
      }),
      config,
    );
    expect(html).toContain(
      "This date is read from the structured <code>provenance:support-until</code> property carried by the attached SBOM documents.",
    );
    expect(html).toContain("This release is supported until <code>2028-11-20</code>.");
  });

  it("attributes a lifecycle-sourced date to the lifecycle.json supportUntil field", () => {
    const html = renderReleasePage(
      makeVm({
        supportWindow: {
          supportUntil: "2028-11-20",
          status: "active",
          daysRemaining: 727,
          craArticle14Compliant: true,
          source: "lifecycle.json",
        },
      }),
      config,
    );
    expect(html).toContain(
      "This date is read from the <code>supportUntil</code> field of the attached <code>lifecycle.json</code> asset.",
    );
    expect(html).not.toContain("provenance:support-until");
  });

  it("states complete declarative sentences when no support window exists", () => {
    const html = renderReleasePage(makeVm(), config);
    expect(html).toContain(
      '<span class="badge badge-neutral">No support window is declared for this release.</span>',
    );
    expect(html).toContain("<div>No support window is declared for this release.</div>");
    expect(html).not.toContain("Supported until");
    expect(html).not.toContain("No support window declared<");
  });
});

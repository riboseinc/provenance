import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config";
import type { Env } from "../src/env";
import {
  buildChannelRegistry,
  buildPackageChannelAvailability,
  channelLabel,
  formatChannelLocator,
  resolveBackingRelease,
} from "../src/kernel/channels";
import type { PackageChannel, ReleaseSummary, TrackedPackage } from "../src/kernel/types";

const ALL_CHANNELS: PackageChannel[] = [
  { kind: "github-releases" },
  {
    kind: "docker-hub",
    repository: "acme/widget",
    tag: "1.2.3",
    digest: `sha256:${"a".repeat(64)}`,
  },
  { kind: "rubygems", gem: "acme-widget", version: "1.2.3" },
  { kind: "homebrew-tap", tap: "acme/homebrew-widget", formula: "acme-widget" },
];

function makePkg(overrides?: Partial<TrackedPackage>): TrackedPackage {
  return {
    repo: "acme/widget",
    name: "widget",
    tier: "A",
    releaseStream: "1.x",
    description: "Acme cryptographic widget",
    ...overrides,
  };
}

function makeRelease(overrides?: Partial<ReleaseSummary>): ReleaseSummary {
  return {
    tag_name: "v1.2.3",
    html_url: "https://github.example/acme/widget/releases/tag/v1.2.3",
    published_at: "2026-11-20T12:00:00Z",
    assets: [{ name: "widget-1.2.3.tar.gz" }],
    ...overrides,
  };
}

function makeEnv(channelsJson: unknown, extra?: Partial<Env>): Env {
  return {
    INSTANCE_NAME: "Acme Provenance",
    CATALOG_JSON: JSON.stringify([
      {
        repo: "acme/widget",
        name: "widget",
        tier: "A",
        releaseStream: "1.x",
        description: "Acme cryptographic widget",
        channels: channelsJson,
      },
    ]),
    ...extra,
  };
}

describe("kernel/channels registry model", () => {
  it("resolves every configured channel kind to its label and channel-specific locator", () => {
    const registry = buildChannelRegistry([makePkg({ channels: ALL_CHANNELS })]);

    expect(registry).toHaveLength(4);
    expect(registry.map((e) => e.kind)).toEqual([
      "github-releases",
      "docker-hub",
      "rubygems",
      "homebrew-tap",
    ]);
    expect(registry.map((e) => e.label)).toEqual([
      "GitHub Releases",
      "Docker Hub",
      "RubyGems",
      "Homebrew Tap",
    ]);
    expect(registry.map((e) => e.locator)).toEqual([
      "acme/widget",
      `acme/widget:1.2.3@sha256:${"a".repeat(64)}`,
      "acme-widget@1.2.3",
      "acme/homebrew-widget/acme-widget",
    ]);
    expect(registry.every((e) => e.repo === "acme/widget")).toBe(true);
  });

  it("renders channel locators directly from coordinates", () => {
    expect(formatChannelLocator({ kind: "github-releases" }, "acme/widget")).toBe("acme/widget");
    expect(
      formatChannelLocator(
        { kind: "docker-hub", repository: "acme/widget", tag: "1.2.3", digest: "sha256:beef" },
        "acme/widget",
      ),
    ).toBe("acme/widget:1.2.3@sha256:beef");
    expect(
      formatChannelLocator({ kind: "rubygems", gem: "acme-widget", version: "1.2.3" }, "acme/widget"),
    ).toBe("acme-widget@1.2.3");
    expect(
      formatChannelLocator(
        { kind: "homebrew-tap", tap: "acme/homebrew-widget", formula: "acme-widget" },
        "acme/widget",
      ),
    ).toBe("acme/homebrew-widget/acme-widget");
    expect(channelLabel("github-releases")).toBe("GitHub Releases");
  });

  it("covers packages beyond Tier A when configuration declares the GitHub Releases channel", () => {
    const registry = buildChannelRegistry([
      makePkg({ channels: [{ kind: "github-releases" }] }),
      makePkg({
        repo: "acme/packager",
        name: "packager",
        tier: "B",
        channels: [{ kind: "github-releases" }],
      }),
      makePkg({ repo: "acme/tooling", name: "tooling", tier: "C" }),
    ]);

    expect(registry.map((e) => e.repo)).toEqual(["acme/widget", "acme/packager"]);
  });

  it("carries the optional instance-supplied channel url", () => {
    const registry = buildChannelRegistry([
      makePkg({
        channels: [{ kind: "rubygems", gem: "acme-widget", version: "1.2.3", url: "https://gems.example/acme-widget" }],
      }),
    ]);
    expect(registry[0]?.url).toBe("https://gems.example/acme-widget");
  });
});

describe("kernel/channels backing release", () => {
  it("prefers the most recent release carrying the lifecycle.json attestation record", () => {
    const releases = [
      makeRelease({ tag_name: "v1.2.4", assets: [{ name: "widget-1.2.4.tar.gz" }] }),
      makeRelease({
        tag_name: "v1.2.3",
        html_url: "https://github.example/acme/widget/releases/tag/v1.2.3",
        assets: [{ name: "widget-1.2.3.tar.gz" }, { name: "lifecycle.json" }],
      }),
    ];
    const backing = resolveBackingRelease(releases);
    expect(backing?.tag_name).toBe("v1.2.3");
  });

  it("falls back to the most recent release and returns undefined when none exist", () => {
    const fallback = resolveBackingRelease([makeRelease({ tag_name: "v1.2.4" })]);
    expect(fallback?.tag_name).toBe("v1.2.4");
    expect(resolveBackingRelease([])).toBeUndefined();
  });

  it("attaches the same backing attested release to every channel of the package", () => {
    const releases = [
      makeRelease({
        tag_name: "v1.2.3",
        html_url: "https://github.example/acme/widget/releases/tag/v1.2.3",
        assets: [{ name: "lifecycle.json" }],
      }),
    ];
    const availability = buildPackageChannelAvailability({
      pkg: makePkg({ channels: ALL_CHANNELS }),
      releases,
    });

    expect(availability).toHaveLength(4);
    for (const entry of availability) {
      expect(entry.backingRelease).toEqual({
        repository: "acme/widget",
        tag: "v1.2.3",
        url: "https://github.example/acme/widget/releases/tag/v1.2.3",
        publishedAt: "2026-11-20T12:00:00Z",
      });
    }
  });

  it("reports a null backing release when the package has no published releases", () => {
    const availability = buildPackageChannelAvailability({
      pkg: makePkg({ channels: ALL_CHANNELS }),
      releases: [],
    });
    expect(availability).toHaveLength(4);
    expect(availability.every((e) => e.backingRelease === null)).toBe(true);
  });
});

describe("config channel parsing", () => {
  it("parses all four channel kinds from CATALOG_JSON", () => {
    const config = loadConfig(makeEnv(ALL_CHANNELS));
    expect(config.catalog[0]?.channels).toEqual(ALL_CHANNELS);
  });

  it("defaults to an empty channel list when a package declares none", () => {
    const config = loadConfig(makeEnv(undefined));
    expect(config.catalog[0]?.channels).toEqual([]);
  });

  it("fails closed on unknown channel kinds", () => {
    expect(() => loadConfig(makeEnv([{ kind: "winget" }]))).toThrow(/unknown kind/);
  });

  it("fails closed on channel coordinates with missing fields", () => {
    expect(() =>
      loadConfig(makeEnv([{ kind: "docker-hub", repository: "acme/widget", tag: "1.2.3" }])),
    ).toThrow(/docker-hub channel requires repository, tag, and digest/);
    expect(() => loadConfig(makeEnv([{ kind: "rubygems", gem: "acme-widget" }]))).toThrow(
      /rubygems channel requires gem and version/,
    );
    expect(() => loadConfig(makeEnv([{ kind: "homebrew-tap", formula: "acme-widget" }]))).toThrow(
      /homebrew-tap channel requires tap and formula/,
    );
  });

  it("fails closed when channels is not an array or a channel url is malformed", () => {
    expect(() => loadConfig(makeEnv({ kind: "github-releases" }))).toThrow(
      /channels must be a JSON array/,
    );
    expect(() =>
      loadConfig(makeEnv([{ kind: "github-releases", url: "not-a-url" }])),
    ).toThrow(/invalid channel url/);
  });
});

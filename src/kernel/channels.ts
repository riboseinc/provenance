import type {
  ChannelAvailability,
  ChannelBackingRelease,
  ChannelKind,
  ChannelRegistryEntry,
  PackageChannel,
  ReleaseSummary,
  TrackedPackage,
} from "./types";

const CHANNEL_LABELS: Record<ChannelKind, string> = {
  "github-releases": "GitHub Releases",
  "docker-hub": "Docker Hub",
  rubygems: "RubyGems",
  "homebrew-tap": "Homebrew Tap",
};

const LIFECYCLE_ASSET_NAME = "lifecycle.json";

export function channelLabel(kind: ChannelKind): string {
  return CHANNEL_LABELS[kind];
}

/**
 * Render the channel-specific locator string for a package's channel coordinate.
 * Every coordinate originates from instance configuration.
 */
export function formatChannelLocator(channel: PackageChannel, repo: string): string {
  switch (channel.kind) {
    case "github-releases":
      return repo;
    case "docker-hub":
      return `${channel.repository}:${channel.tag}@${channel.digest}`;
    case "rubygems":
      return `${channel.gem}@${channel.version}`;
    case "homebrew-tap":
      return `${channel.tap}/${channel.formula}`;
  }
}

/**
 * Flatten the configured channels of every tracked package into registry entries.
 * This is a pure projection of configuration and performs no upstream requests.
 */
export function buildChannelRegistry(catalog: TrackedPackage[]): ChannelRegistryEntry[] {
  const entries: ChannelRegistryEntry[] = [];
  for (const pkg of catalog) {
    for (const channel of pkg.channels ?? []) {
      entries.push({
        repo: pkg.repo,
        kind: channel.kind,
        label: channelLabel(channel.kind),
        locator: formatChannelLocator(channel, pkg.repo),
        url: channel.url,
      });
    }
  }
  return entries;
}

/**
 * Pick the GitHub release that backs a package's distribution channels:
 * the most recent release carrying the lifecycle.json attestation record is
 * preferred, and the most recent release is used otherwise.
 */
export function resolveBackingRelease(
  releases: ReleaseSummary[],
): ReleaseSummary | undefined {
  return (
    releases.find((r) => r.assets.some((a) => a.name === LIFECYCLE_ASSET_NAME)) ??
    releases[0]
  );
}

/**
 * Resolve every configured channel of one package against its published
 * releases, attaching the backing attested GitHub release to each channel.
 */
export function buildPackageChannelAvailability(params: {
  pkg: TrackedPackage;
  releases: ReleaseSummary[];
}): ChannelAvailability[] {
  const backing = resolveBackingRelease(params.releases);
  const backingRelease: ChannelBackingRelease | null = backing
    ? {
        repository: params.pkg.repo,
        tag: backing.tag_name,
        url: backing.html_url,
        publishedAt: backing.published_at,
      }
    : null;

  return (params.pkg.channels ?? []).map((channel) => ({
    repo: params.pkg.repo,
    kind: channel.kind,
    label: channelLabel(channel.kind),
    locator: formatChannelLocator(channel, params.pkg.repo),
    url: channel.url,
    backingRelease,
  }));
}

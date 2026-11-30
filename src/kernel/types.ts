export type SbomFormat = "spdx-3.0" | "cyclonedx-1.7";

export type ComponentHash = {
  algorithm: string;
  value: string;
};

export type SbomComponent = {
  id: string;
  name: string;
  version: string;
  purl?: string;
  cpe?: string;
  supplier?: string;
  hashes: ComponentHash[];
  licenses: string[];
  isRoot?: boolean;
};

export type SbomDependency = {
  from: string;
  to: string[];
  relationship: "dependsOn" | "contains";
};

export type SbomMetadata = {
  author?: string;
  timestamp?: string;
  toolName?: string;
  toolVersion?: string;
  sbomVersion?: number;
  generationContext?: string;
  signatureReference?: string;
  /** Declared end-of-support date parsed from the structured `provenance:support-until` property. */
  supportUntil?: string;
};

export type SbomDocument = {
  format: SbomFormat;
  metadata: SbomMetadata;
  components: SbomComponent[];
  dependencies: SbomDependency[];
  licenses: string[];
};

export type AttestationStatus = "attested" | "skipped-private-repo" | "disabled";

export type LifecycleDocument = {
  schemaVersion: "1.0";
  repository: string;
  releaseTag: string;
  supportUntil: string;
  publishedAt: string;
  author: string;
  attestation: {
    enabled: boolean;
    status: AttestationStatus;
  };
};

export type SupportWindowStatus = "active" | "expiring" | "eol";

export type LifecycleEvaluation = {
  repository: string;
  releaseTag: string;
  supportUntil: string;
  publishedAt: string;
  author: string;
  status: SupportWindowStatus;
  daysRemaining: number;
  craArticle14Compliant: boolean;
  attestationStatus: AttestationStatus;
};

export type VulnerabilitySeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export type VulnerabilityMatch = {
  id: string;
  source: "OSV" | "GHSA";
  aliases: string[];
  summary: string;
  severity: VulnerabilitySeverity;
  url?: string;
  affectedComponents: Array<{
    name: string;
    version: string;
    purl?: string;
    fixedVersion?: string;
  }>;
};

export type VulnerabilityReport = {
  status: "clean" | "affected";
  checkedComponents: number;
  advisories: VulnerabilityMatch[];
};

export type PublicPrRecord = {
  number: number;
  title: string;
  url: string;
  mergedAt: string;
  authorLogin: string;
  comments: Array<{
    id: number | string;
    url: string;
    authorLogin: string;
    body: string;
    createdAt: string;
  }>;
};

export type PublicAttributionRecord = {
  prNumber: number;
  prTitle: string;
  prUrl: string;
  mergedAt: string;
  authorLogin: string;
  instrument: string;
  attributionStatement: string;
  commentUrl: string;
};

export type AttestationVerification = {
  status: AttestationStatus;
  repository: string;
  releaseTag: string;
  commands: Array<{
    artifactName: string;
    command: string;
  }>;
  note: string;
};

export type OpenVexStatus = "not_affected" | "affected" | "fixed" | "under_investigation";

export type OpenVexStatement = {
  vulnerabilityName: string;
  vulnerabilityAliases: string[];
  products: string[];
  status: OpenVexStatus;
  justification?: string;
  impactStatement?: string;
  actionStatement?: string;
  statusNotes?: string;
};

export type OpenVexDocument = {
  context: string;
  id: string;
  author: string;
  timestamp: string;
  version: number;
  statements: OpenVexStatement[];
};

/** Support window evaluated from a structured date, with the artifact it came from. */
export type SupportWindowEvaluation = {
  supportUntil: string;
  status: SupportWindowStatus;
  daysRemaining: number;
  craArticle14Compliant: boolean;
  source: "sbom-property" | "lifecycle.json";
};

/** Copy-runnable verification commands taught by the release page. */
export type ReleaseVerifyCommands = {
  ghCommands: Array<{ artifactName: string; command: string }>;
  cosignCommand?: string;
  cosignImageRef?: string;
  identityRegexp?: string;
  buildxCommand?: string;
  buildxImageRef?: string;
};

export type PackageTier = "A" | "B" | "C";

export type ChannelKind = "github-releases" | "docker-hub" | "rubygems" | "homebrew-tap";

type ChannelCoordinatesBase = {
  /** Optional instance-supplied public URL for the channel coordinate. */
  url?: string;
};

/** GitHub Releases is identified by the tracked repository itself. */
export type GitHubReleasesChannel = ChannelCoordinatesBase & {
  kind: "github-releases";
};

/** Docker Hub is identified by repository, tag, and immutable digest. */
export type DockerHubChannel = ChannelCoordinatesBase & {
  kind: "docker-hub";
  repository: string;
  tag: string;
  digest: string;
};

/** RubyGems is identified by gem name and version. */
export type RubyGemsChannel = ChannelCoordinatesBase & {
  kind: "rubygems";
  gem: string;
  version: string;
};

/** A Homebrew tap is identified by tap slug and formula name. */
export type HomebrewTapChannel = ChannelCoordinatesBase & {
  kind: "homebrew-tap";
  tap: string;
  formula: string;
};

export type PackageChannel =
  | GitHubReleasesChannel
  | DockerHubChannel
  | RubyGemsChannel
  | HomebrewTapChannel;

export type TrackedPackage = {
  repo: string;
  name: string;
  tier: PackageTier;
  releaseStream: string;
  description: string;
  osvFeedUrl?: string;
  ghsaFeedUrl?: string;
  /** Distribution channels through which this package's releases are obtainable. */
  channels?: PackageChannel[];
};

/** Minimal release shape needed to resolve a channel's backing release. */
export type ReleaseSummary = {
  tag_name: string;
  html_url: string;
  published_at: string | null;
  assets: Array<{ name: string }>;
};

/** A channel coordinate resolved against the tracked catalog, without upstream data. */
export type ChannelRegistryEntry = {
  repo: string;
  kind: ChannelKind;
  label: string;
  locator: string;
  url?: string;
};

export type ChannelBackingRelease = {
  repository: string;
  tag: string;
  url: string;
  publishedAt: string | null;
};

/** A catalog channel entry paired with the attested GitHub release that backs it. */
export type ChannelAvailability = ChannelRegistryEntry & {
  backingRelease: ChannelBackingRelease | null;
};

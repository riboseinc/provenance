import type { DockerHubChannel, ReleaseVerifyCommands } from "./types";

/**
 * Escape a literal string for use inside a Go RE2 regular expression.
 * Owner and repo segments may contain dots, which must not act as wildcards.
 */
function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Match a Docker Hub channel coordinate to a release tag (with or without a leading `v`). */
export function channelMatchesTag(channel: DockerHubChannel, releaseTag: string): boolean {
  const normalized = releaseTag.replace(/^v/, "");
  return channel.tag === releaseTag || channel.tag === normalized;
}

/**
 * Build the three copy-runnable verification commands taught by the release page:
 * a per-artifact `gh attestation verify`, a keyless `cosign verify` constrained to
 * this repository's Actions identity, and a digest-pinned `docker buildx imagetools inspect`.
 * Every value is filled from the release and its public channel coordinates; the
 * caller runs these commands itself — this module never executes them.
 */
export function buildVerifyCommands(params: {
  repository: string;
  releaseTag: string;
  artifactNames: string[];
  imageChannel?: DockerHubChannel;
}): ReleaseVerifyCommands {
  const identityRegexp = `https://github.com/${escapeRegExp(params.repository)}/.*`;

  const ghCommands = params.artifactNames.map((artifactName) => ({
    artifactName,
    command: `gh attestation verify ${artifactName} -R ${params.repository}`,
  }));

  if (!params.imageChannel) {
    return { ghCommands };
  }

  const imageRepository = params.imageChannel.repository;
  const cosignImageRef = `${imageRepository}:${params.imageChannel.tag}`;
  const buildxImageRef = `${imageRepository}@${params.imageChannel.digest}`;

  return {
    ghCommands,
    identityRegexp,
    cosignImageRef,
    cosignCommand: `cosign verify --certificate-identity-regexp '${identityRegexp}' --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' ${cosignImageRef}`,
    buildxImageRef,
    buildxCommand: `docker buildx imagetools inspect ${buildxImageRef}`,
  };
}

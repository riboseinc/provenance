import { describe, expect, it } from "vitest";
import { buildVerifyCommands, channelMatchesTag } from "../src/kernel/verify";

const IMAGE_CHANNEL = {
  kind: "docker-hub" as const,
  repository: "acme/widget",
  tag: "1.2.3",
  digest: `sha256:${"d".repeat(64)}`,
};

describe("kernel/verify", () => {
  it("builds the three copy-runnable command blocks from release values", () => {
    const cmds = buildVerifyCommands({
      repository: "acme/widget",
      releaseTag: "v1.2.3",
      artifactNames: ["widget-1.2.3.tar.gz"],
      imageChannel: IMAGE_CHANNEL,
    });

    expect(cmds.ghCommands).toEqual([
      {
        artifactName: "widget-1.2.3.tar.gz",
        command: "gh attestation verify widget-1.2.3.tar.gz -R acme/widget",
      },
    ]);
    expect(cmds.identityRegexp).toBe("https://github.com/acme/widget/.*");
    expect(cmds.cosignImageRef).toBe("acme/widget:1.2.3");
    expect(cmds.cosignCommand).toBe(
      `cosign verify --certificate-identity-regexp 'https://github.com/acme/widget/.*' --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' acme/widget:1.2.3`,
    );
    expect(cmds.buildxImageRef).toBe(`acme/widget@sha256:${"d".repeat(64)}`);
    expect(cmds.buildxCommand).toBe(
      `docker buildx imagetools inspect acme/widget@sha256:${"d".repeat(64)}`,
    );
  });

  it("escapes regexp metacharacters in the certificate identity", () => {
    const cmds = buildVerifyCommands({
      repository: "acme Co./widget",
      releaseTag: "v1.0.0",
      artifactNames: [],
      imageChannel: IMAGE_CHANNEL,
    });
    expect(cmds.identityRegexp).toBe("https://github.com/acme Co\\./widget/.*");
    expect(cmds.cosignCommand).toContain("'https://github.com/acme Co\\./widget/.*'");
  });

  it("omits image commands when no image channel matches the release", () => {
    const cmds = buildVerifyCommands({
      repository: "acme/widget",
      releaseTag: "v1.2.3",
      artifactNames: ["widget-1.2.3.tar.gz"],
    });
    expect(cmds.ghCommands).toHaveLength(1);
    expect(cmds.cosignCommand).toBeUndefined();
    expect(cmds.buildxCommand).toBeUndefined();
  });

  it("matches channel tags with or without a leading v", () => {
    expect(channelMatchesTag(IMAGE_CHANNEL, "v1.2.3")).toBe(true);
    expect(channelMatchesTag(IMAGE_CHANNEL, "1.2.3")).toBe(true);
    expect(channelMatchesTag(IMAGE_CHANNEL, "v9.9.9")).toBe(false);
  });
});

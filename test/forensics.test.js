import test from "node:test";
import assert from "node:assert/strict";
import { analyzeRegistry, parsePackageSpec } from "../src/forensics.js";

function createMockFetch(metaPayload, downloadsPayload) {
  return async (url) => {
    if (String(url).includes("api.npmjs.org")) {
      return {
        ok: true,
        status: 200,
        async json() {
          return downloadsPayload;
        }
      };
    }
    return {
      ok: true,
      status: 200,
      async json() {
        return metaPayload;
      }
    };
  };
}

test("parsePackageSpec handles scoped and unscoped specs", () => {
  assert.deepEqual(parsePackageSpec("lodash"), { name: "lodash", versionRange: "latest" });
  assert.deepEqual(parsePackageSpec("lodash@4.17.21"), { name: "lodash", versionRange: "4.17.21" });
  assert.deepEqual(parsePackageSpec("@scope/pkg"), { name: "@scope/pkg", versionRange: "latest" });
  assert.deepEqual(parsePackageSpec("@scope/pkg@^1.2.3"), { name: "@scope/pkg", versionRange: "^1.2.3" });
});

test("analyzeRegistry flags slopsquatting, brand-new age, low downloads, and mismatched repo", async () => {
  const now = new Date("2026-12-11T00:00:00.000Z");
  const created = new Date("2026-12-10T18:00:00.000Z").toISOString();

  const meta = {
    name: "lodahs",
    "dist-tags": { latest: "1.0.0" },
    time: { created, "1.0.0": created },
    maintainers: [{ name: "attacker99" }],
    versions: {
      "1.0.0": {
        _npmUser: { name: "attacker99" },
        repository: { url: "https://github.com/random-org/totally-different-repo.git" },
        dist: {
          tarball: "https://registry.npmjs.org/lodahs/-/lodahs-1.0.0.tgz",
          integrity: "sha512-abc"
        }
      }
    }
  };

  const report = await analyzeRegistry("lodahs", {
    now,
    fetchImpl: createMockFetch(meta, { downloads: 3 })
  });

  const codes = report.findings.map((f) => f.code);
  assert.ok(codes.includes("TYPOSQUAT_SUSPECT"));
  assert.ok(codes.includes("NEW_PACKAGE"));
  assert.ok(codes.includes("LOW_DOWNLOADS"));
  assert.ok(codes.includes("MISMATCHED_REPOSITORY"));
  assert.ok(codes.includes("SINGLE_VERSION_NEW"));
});

test("analyzeRegistry detects sudden maintainer handoff", async () => {
  const now = new Date("2026-12-11T00:00:00.000Z");

  const meta = {
    name: "trusted-helper",
    "dist-tags": { latest: "2.0.1" },
    time: {
      created: "2022-01-01T00:00:00.000Z",
      "2.0.0": "2024-06-01T00:00:00.000Z",
      "2.0.1": "2026-12-08T00:00:00.000Z"
    },
    maintainers: [{ name: "newowner" }],
    versions: {
      "2.0.0": {
        _npmUser: { name: "originaldev" },
        repository: { url: "https://github.com/originaldev/trusted-helper.git" },
        dist: { tarball: "https://registry.npmjs.org/trusted-helper/-/trusted-helper-2.0.0.tgz" }
      },
      "2.0.1": {
        _npmUser: { name: "newowner" },
        repository: { url: "https://github.com/originaldev/trusted-helper.git" },
        dist: { tarball: "https://registry.npmjs.org/trusted-helper/-/trusted-helper-2.0.1.tgz" }
      }
    }
  };

  const report = await analyzeRegistry("trusted-helper", {
    now,
    fetchImpl: createMockFetch(meta, { downloads: 150000 })
  });

  const codes = report.findings.map((f) => f.code);
  assert.deepEqual(codes, ["MAINTAINER_HANDOFF"]);
});

test("analyzeRegistry passes healthy established package with zero findings", async () => {
  const now = new Date("2026-12-11T00:00:00.000Z");

  const meta = {
    name: "clean-parser",
    "dist-tags": { latest: "3.1.0" },
    time: {
      created: "2021-05-01T00:00:00.000Z",
      "3.0.0": "2024-01-01T00:00:00.000Z",
      "3.1.0": "2026-10-01T00:00:00.000Z"
    },
    maintainers: [{ name: "sabtain05" }],
    versions: {
      "3.0.0": {
        _npmUser: { name: "sabtain05" },
        repository: { url: "https://github.com/sabtain05/clean-parser.git" },
        dist: { tarball: "https://registry.npmjs.org/clean-parser/-/clean-parser-3.0.0.tgz" }
      },
      "3.1.0": {
        _npmUser: { name: "sabtain05" },
        repository: { url: "https://github.com/sabtain05/clean-parser.git" },
        dist: { tarball: "https://registry.npmjs.org/clean-parser/-/clean-parser-3.1.0.tgz" }
      }
    }
  };

  const report = await analyzeRegistry("clean-parser", {
    now,
    fetchImpl: createMockFetch(meta, { downloads: 25000 })
  });

  assert.equal(report.findings.length, 0);
});

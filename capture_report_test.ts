/** Tests for capture_report.ts — the swamp-native capture report. Uses an
 * in-memory dataRepository mock; no real CS data or files. */
import { assert, assertEquals } from "jsr:@std/assert@1";
import { type RepoLike, report } from "./capture_report.ts";

const enc = (o: unknown) => new TextEncoder().encode(JSON.stringify(o));

/** Build a mock dataRepository over a {name: {version: json}} store + specName tags. */
function mockRepo(
  store: Record<string, Record<number, unknown>>,
  specs: Array<{ name: string; version: number; specName: string }>,
): RepoLike {
  return {
    getContent(_t, _m, dataName, version) {
      const vs = store[dataName];
      if (!vs) return Promise.resolve(null);
      const v = version ?? Math.max(...Object.keys(vs).map(Number));
      return Promise.resolve(vs[v] ? enc(vs[v]) : null);
    },
    findAllForModel() {
      return Promise.resolve(
        specs.map((s) => ({
          name: s.name,
          version: s.version,
          tags: { specName: s.specName },
        })),
      );
    },
  };
}

Deno.test("capture-report: empty model → no-session message", async () => {
  const res = await report.execute({
    modelType: "@vcjdeboer/session-ingest",
    modelId: "m",
    dataRepository: mockRepo({}, []),
  });
  assert(res.markdown.includes("No captured session"));
  assertEquals(res.json.error, "no captured session");
});

Deno.test("capture-report: inspect-only session resolves to itself, never the sealed bundle", async () => {
  // Reproduces the bug: the model has ONE sealed session (demo, with a
  // bundle-manifest) and one INSPECT-only session (sample, a `manifest` facet and
  // no bundle-manifest). Asking for the inspected session must render IT — not
  // fall back to the unrelated sealed bundle.
  const sealed = "proj_demo";
  const inspected = "proj_sample";
  const store = {
    [sealed]: {
      1: { origin: { project: { id: sealed, name: "demo" } } },
      2: {
        items: [{ name: "transcript", ref: `transcript/${sealed}@3`, checksum: "t" }],
        stamp: "witnessed",
      },
      3: {
        origin: { project: { id: sealed, name: "demo" } },
        turns: [{ type: "userTyped", blocks: [{ type: "text", text: "demo only prompt" }] }],
      },
    },
    [inspected]: {
      1: {
        origin: { project: { id: inspected, name: "sample session" } },
        messages: { total: 4341, userTyped: 101 },
        artifacts: { distinct: 233 },
        nDistinctEnvs: 3,
        nFrames: 171,
        verificationChecks: { total: 91, byVerdict: { fail: 17, warn: 50, pass: 24 } },
      },
    },
  };
  const specs = [
    { name: sealed, version: 1, specName: "manifest" },
    { name: sealed, version: 2, specName: "bundle-manifest" },
    { name: sealed, version: 3, specName: "transcript" },
    { name: inspected, version: 1, specName: "manifest" }, // inspect-only: NO bundle-manifest
  ];
  const res = await report.execute({
    modelType: "@vcjdeboer/session-ingest",
    modelId: "m",
    dataRepository: mockRepo(store, specs),
    methodArgs: { project: inspected },
  });
  // renders the inspected session…
  assertEquals((res.json as Record<string, unknown>).session, "sample session");
  assert(res.markdown.includes("sample session"));
  // …its own manifest counts (4341 messages, 91-check tally)…
  assert(res.markdown.includes("4341"), "inspected message count");
  assert(res.markdown.includes("91"), "inspected reviewer total");
  // …and NEVER leaks the other (sealed) session's content…
  assert(!res.markdown.includes("demo only prompt"), "must not leak the sealed session");
  assert(res.json.session !== "demo", "must not resolve to the sealed bundle");
  // …and is honest that it isn't a sealed bundle.
  assert(
    /inspect|not sealed|unsealed/i.test(res.markdown),
    "should mark the session as inspected/unsealed",
  );
});

Deno.test("capture-report: requested project absent → scoped not-found, not a wrong render", async () => {
  const sealed = "proj_demo";
  const store = {
    [sealed]: {
      1: { origin: { project: { id: sealed, name: "demo" } } },
      2: { items: [], stamp: "witnessed" },
    },
  };
  const specs = [
    { name: sealed, version: 1, specName: "manifest" },
    { name: sealed, version: 2, specName: "bundle-manifest" },
  ];
  const res = await report.execute({
    modelType: "@vcjdeboer/session-ingest",
    modelId: "m",
    dataRepository: mockRepo(store, specs),
    methodArgs: { project: "proj_does_not_exist" },
  });
  assertEquals(res.json.error, "session not found");
  assert(!res.markdown.includes("demo"), "must not render an unrelated session");
});

Deno.test("capture-report: mines tools, skills, reviewer tally, prompts from sealed facets", async () => {
  const rn = "proj_x";
  const store = {
    [rn]: {
      1: {
        origin: { project: { id: rn, name: "Demo session" } },
        verificationChecks: {
          total: 3,
          byVerdict: { fail: 1, warn: 1, pass: 1 },
        },
        messages: { total: 10, userTyped: 1 },
        artifacts: { distinct: 2 },
        nFrames: 4,
        nDistinctEnvs: 1,
      },
      2: {
        // bundle-manifest references every facet's sealed version (the report
        // resolves facet versions from these refs, as the real seal produces).
        items: [
          { name: "cells", ref: `cells/${rn}@3`, checksum: "c" },
          { name: "skills", ref: `skills/${rn}@4`, checksum: "s" },
          { name: "lockenv", ref: `lockenv/${rn}@5`, checksum: "l" },
          { name: "transcript", ref: `transcript/${rn}@6`, checksum: "t" },
          { name: "review", ref: `review/${rn}@7`, checksum: "r" },
        ],
        stamp: "witnessed",
      },
      3: {
        cells: [
          { language: "bash", source: "hyphy absrel --alignment x.fa" },
          { language: "python", source: "import numpy\nimport pandas" },
          { language: "r", source: "library(RERconverge)" },
        ],
      },
      4: { skills: [{ name: "figure-style", symbols: ["a", "b", "c"] }] },
      5: {
        locks: [{
          environmentName: "python",
          pythonVersion: "3.11",
          packageCount: 95,
        }],
      },
      6: {
        turns: [{
          type: "userTyped",
          blocks: [{ type: "text", text: "how does demo evolve" }],
        }],
      },
      7: {
        total: 2,
        byVerdict: { fail: 1, warn: 1 },
        checks: [
          {
            verdict: "fail",
            severity: "low",
            claim: "L128V value mismatch",
            evidence: "0.00003 vs computed 0.0000167",
            reviewerModel: "claude-sonnet-5",
          },
          { verdict: "warn", claim: "unverified assumption", evidence: "" },
        ],
      },
    },
  };
  const specs = [
    { name: rn, version: 1, specName: "manifest" },
    { name: rn, version: 2, specName: "bundle-manifest" },
    { name: rn, version: 3, specName: "cells" },
    { name: rn, version: 4, specName: "skills" },
    { name: rn, version: 5, specName: "lockenv" },
    { name: rn, version: 6, specName: "transcript" },
    { name: rn, version: 7, specName: "review" },
  ];
  const res = await report.execute({
    modelType: "@vcjdeboer/session-ingest",
    modelId: "m",
    dataRepository: mockRepo(store, specs),
    methodArgs: { project: "Demo session" },
  });
  // resolved the right session
  assert(res.markdown.includes("Demo session"));
  // tools + packages + skills mined from the sealed facets
  assert(res.markdown.includes("hyphy"), "CLI tool");
  assert(res.markdown.includes("RERconverge"), "R package");
  assert(res.markdown.includes("figure-style"), "CS skill");
  assert(res.markdown.includes("numpy"), "python package");
  // reviewer detail from the sealed review facet (claim + evidence, not just tally)
  assert(res.markdown.includes("1 fail"));
  assert(res.markdown.includes("L128V value mismatch"), "sealed claim");
  assert(res.markdown.includes("0.0000167"), "sealed evidence");
  // prompt captured
  assert(res.markdown.includes("how does demo evolve"));
  // structured json mirrors it
  const j = res.json as Record<string, unknown>;
  // prefers the sealed review facet (total 2) over the manifest tally (3)
  assertEquals((j.reviewer as { total: number }).total, 2);
  assertEquals((j.reviewer as { detailSealed: boolean }).detailSealed, true);
  assertEquals((j.prompts as string[]).length, 1);
});

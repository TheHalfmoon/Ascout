import { createServer } from "node:http";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import {
  ProviderCircuitBreakerV3,
  runLocalMultiEngineAiReviewV3,
} from "../src/assurance/review/ai-orchestrator.js";
import {
  buildReviewRequestV1,
  callLocalReviewModelV1,
  callOpenAICompatibleModelV1,
} from "../src/assurance/review/local-review-provider.js";
import {
  parseRemoteEndpointV1,
  runRemoteReviewV1,
} from "../src/assurance/review/remote-review.js";

const cleanDirs: string[] = [];
afterEach(() => {
  for (const d of cleanDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function startMockServer(
  handler: (url: string, body: string) => { status: number; body: string },
): Promise<{ endpoint: string; close: () => Promise<void> }> {
  return new Promise((resolvePromise) => {
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const reply = handler(req.url ?? "/", Buffer.concat(chunks).toString("utf8"));
        res.writeHead(reply.status, { "content-type": "application/json" });
        res.end(reply.body);
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (addr === null || typeof addr === "string") throw new Error("Expected TCP address");
      resolvePromise({
        endpoint: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise<void>((done) => {
            server.closeAllConnections?.();
            server.close(() => done());
          }),
      });
    });
  });
}

describe("Local model think:false payload and bounded HTTP retry/circuit-breaker resilience", () => {
  it("disables chain-of-thought reasoning with bounded context on qwen3/deepseek-r1/qwq models while keeping standard models unchanged", () => {
    const qwenReq = buildReviewRequestV1("qwen3:4b", "diff-body") as Record<string, unknown>;
    expect(qwenReq).toMatchObject({
      model: "qwen3:4b",
      stream: false,
      think: false,
      format: "json",
      options: { temperature: 0, num_ctx: 8192, num_predict: 1024 },
    });

    const deepseekReq = buildReviewRequestV1("deepseek-r1:7b", "diff-body") as Record<string, unknown>;
    expect(deepseekReq.think).toBe(false);

    const stdReq = buildReviewRequestV1("qwen2.5-coder:1.5b", "diff-body") as Record<string, unknown>;
    expect(stdReq).not.toHaveProperty("think");
    expect(stdReq.options).toEqual({ temperature: 0 });
  });

  it("retries HTTP 429 and 503 with exponential backoff on local Ollama and OpenAI-compatible endpoints and aborts cleanly", async () => {
    let attempts = 0;
    const sleeps: number[] = [];
    const srv = await startMockServer((url) => {
      if (url === "/api/version") return { status: 200, body: JSON.stringify({ version: "0.9.1" }) };
      attempts += 1;
      if (attempts === 1) return { status: 429, body: JSON.stringify({ error: "rate limit" }) };
      if (attempts === 2) return { status: 503, body: JSON.stringify({ error: "overloaded" }) };
      return {
        status: 200,
        body: JSON.stringify({
          message: { content: JSON.stringify({ findings: [] }) },
          choices: [{ message: { content: JSON.stringify({ findings: [] }) } }],
        }),
      };
    });

    try {
      const ollamaOk = await callLocalReviewModelV1({
        endpoint: srv.endpoint,
        model: "qwen3:4b",
        diff: "const x = 1;",
        timeoutMs: 5_000,
        maxResponseBytes: 64 * 1024,
        backoffBaseMs: 25,
        sleep: async (ms) => {
          sleeps.push(ms);
        },
      });
      expect(ollamaOk).toEqual({ ok: true, version: "0.9.1", content: JSON.stringify({ findings: [] }) });
      expect(attempts).toBe(3);
      expect(sleeps).toEqual([25, 50]);

      attempts = 0;
      const openaiSleeps: number[] = [];
      const oaiOk = await callOpenAICompatibleModelV1({
        endpoint: srv.endpoint,
        model: "qwen3:4b",
        diff: "const x = 1;",
        timeoutMs: 5_000,
        maxResponseBytes: 64 * 1024,
        backoffBaseMs: 10,
        sleep: async (ms) => {
          openaiSleeps.push(ms);
        },
      });
      expect(oaiOk).toEqual({ ok: true, version: "unknown", content: JSON.stringify({ findings: [] }) });
      expect(attempts).toBe(3);
      expect(openaiSleeps).toEqual([10, 20]);

      const ac = new AbortController();
      const always503 = await startMockServer(() => ({ status: 503, body: "busy" }));
      try {
        const aborted = await callLocalReviewModelV1({
          endpoint: always503.endpoint,
          model: "qwen3:4b",
          diff: "x",
          timeoutMs: 5_000,
          maxResponseBytes: 64 * 1024,
          signal: ac.signal,
          sleep: async () => {
            ac.abort();
            throw new Error("aborted");
          },
        });
        expect(aborted).toEqual({ ok: false, reason: "the review was cancelled" });
      } finally {
        await always503.close();
      }
    } finally {
      await srv.close();
    }
  });

  it("retries transient HTTP 503 responses in runRemoteReviewV1 without modifying host or failing open", async () => {
    const repo = mkdtempSync(join(tmpdir(), "ascout-remote-retry-"));
    cleanDirs.push(repo);
    mkdirSync(join(repo, "src"), { recursive: true });
    writeFileSync(join(repo, "src", "app.ts"), "export const a = 1;\nexport const b = 2;\n");

    const parsedEndpoint = parseRemoteEndpointV1("https://api.example.com/v1/chat/completions");
    expect(typeof parsedEndpoint).toBe("object");
    if (typeof parsedEndpoint === "string") throw new Error(parsedEndpoint);

    let transportCalls = 0;
    const backoffDelays: number[] = [];
    const res = await runRemoteReviewV1({
      repositoryRoot: repo,
      target_id: "remote:test",
      head_sha: "a".repeat(40),
      config: {
        state: "loaded",
        path: join(repo, "..", "outside-remote.json"),
        config: {
          provider: "openai-compatible",
          endpoint: parsedEndpoint,
          model: "model-x",
          model_family: "other",
          credential_env: "ASCOUT_TEST_REMOTE_KEY",
          repositories: [repo],
          limits: { max_payload_bytes: 32 * 1024, max_output_tokens: 1000 },
          exclude: [],
        },
      },
      changed_files: [
        {
          path: "src/app.ts",
          change_kind: "modified",
          line_semantics: "text",
          changed_new_line_ranges: [[1, 2]],
        },
      ] as never,
      changes: [{ path: "src/app.ts", kind: "modified" }] as never,
      readText: () => "export const a = 1;\nexport const b = 2;\n",
      redact: (t) => t,
      gitleaksPath: null,
      dryRun: false,
      env: { ASCOUT_TEST_REMOTE_KEY: "secret-token-value-123" },
      confirm: () => "api.example.com",
      scan: async () => ({ kind: "clean" }),
      resolve: async () => [{ address: "93.184.216.34", family: 4 }],
      backoffBaseMs: 15,
      sleep: async (ms) => {
        backoffDelays.push(ms);
      },
      transport: async () => {
        transportCalls += 1;
        if (transportCalls === 1) return { status: 503, text: "capacity exhausted" };
        return {
          status: 200,
          text: JSON.stringify({ choices: [{ message: { content: JSON.stringify({ findings: [] }) } }] }),
        };
      },
    });

    expect(res.kind).toBe("review");
    expect(transportCalls).toBe(2);
    expect(backoffDelays).toEqual([15]);
  });

  it("opens ProviderCircuitBreakerV3 after consecutive transient failures and falls back cleanly to healthy authorized engines", async () => {
    const repo = mkdtempSync(join(tmpdir(), "ascout-cb-test-"));
    cleanDirs.push(repo);
    mkdirSync(join(repo, "src"), { recursive: true });

    let failingChatHits = 0;
    let failingTotalHits = 0;
    const failingServer = await startMockServer((url) => {
      failingTotalHits += 1;
      if (url === "/api/version") return { status: 200, body: JSON.stringify({ version: "0.9.1" }) };
      failingChatHits += 1;
      return { status: 503, body: JSON.stringify({ error: "capacity" }) };
    });
    const healthyServer = await startMockServer((url) => {
      if (url === "/api/version") return { status: 200, body: JSON.stringify({ version: "0.9.1" }) };
      return {
        status: 200,
        body: JSON.stringify({
          message: {
            content: JSON.stringify({
              findings: [
                {
                  path: "src/target.ts",
                  start_line: 1,
                  end_line: 1,
                  severity: "major",
                  category: "bug",
                  message: "Null return value unchecked on caller path.",
                },
              ],
            }),
          },
        }),
      };
    });

    try {
      const breaker = new ProviderCircuitBreakerV3(2);
      const out = await runLocalMultiEngineAiReviewV3({
        repositoryRoot: repo,
        circuitBreaker: breaker,
        promptInput: {
          reviewInput: {
            target_id: "cb-test",
            head_sha: "b".repeat(40),
            scope_kind: "commit",
            base_ref: "main",
            files: [
              {
                path: "src/target.ts",
                change_kind: "modified",
                line_semantics: "text",
                changed_new_line_ranges: [[1, 2]],
                content: "export const bad = null;\n",
              },
            ],
          },
        },
        engines: [
          {
            kind: "ollama",
            engine_id: "primary-fail-1",
            endpoint: failingServer.endpoint,
            model: "qwen3:4b",
          },
          {
            kind: "ollama",
            engine_id: "primary-fail-2",
            endpoint: failingServer.endpoint,
            model: "qwen3:4b",
          },
          {
            kind: "ollama",
            engine_id: "primary-circuit-skipped",
            endpoint: failingServer.endpoint,
            model: "qwen3:4b",
          },
          {
            kind: "ollama",
            engine_id: "fallback-healthy",
            endpoint: healthyServer.endpoint,
            model: "qwen2.5-coder:1.5b",
          },
        ],
      });

      expect(failingChatHits).toBe(6); // 2 failures * (1 initial + 2 retries), 3rd skipped by open circuit
      expect(failingTotalHits).toBe(8); // 2 * (1 /api/version + 3 /api/chat)
      expect(breaker.isOpen({ kind: "ollama", target: failingServer.endpoint })).toBe(true);
      expect(out.engine_runs.find((r) => r.engine_id === "primary-circuit-skipped")?.status).toBe("skipped");
      expect(out.engine_runs.find((r) => r.engine_id === "fallback-healthy")?.status).toBe("ok");
      expect(out.limitations.some((l) => l.includes("Circuit breaker open"))).toBe(true);
      expect(out.candidates).toHaveLength(1);
      expect(out.candidates[0]!.engine_id).toBe("fallback-healthy");
    } finally {
      await failingServer.close();
      await healthyServer.close();
    }
  }, 60_000);
});

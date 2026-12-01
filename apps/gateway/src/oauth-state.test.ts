import { createHash } from "node:crypto";
import { request as httpRequest } from "node:http";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import express from "express";
import request from "supertest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { OAuthService } from "./oauth.js";
import type { GatewayRuntimeConfig } from "./config.js";

describe("OAuth state compatibility", () => {
  let temporary: string;
  let app: ReturnType<typeof express>;
  let authorization: Record<string, string>;
  const verifier = "v".repeat(43);
  const origin = "https://oauth-redirect.googleusercontent.com";
  const redirectUri = origin + "/r/test-client";
  const resource = "https://gateway.example/mcp";
  beforeEach(async () => {
    temporary = await mkdtemp(path.join(os.tmpdir(), "queqiao-oauth-state-"));
    const config: GatewayRuntimeConfig = { port: 7575, managementPort: 7576, workerSessionHost: "127.0.0.1", workerSessionPort: 7577, publicBaseUrl: new URL("https://gateway.example/"), resourceUrl: resource, stateDir: temporary, approvalSecret: "test-approval", jwtSecret: new TextEncoder().encode("test-signing-secret-with-at-least-thirty-two-bytes"), trustProxyHops: 0, allowedRedirectOrigins: new Set([origin]), extensions: [], configDirectory: temporary };
    const oauth = new OAuthService(config); await oauth.initialize();
    app = express(); app.use(oauth.router);
    const registered = await request(app).post("/oauth/register").send({ client_name: "Gemini fixture", redirect_uris: [redirectUri], token_endpoint_auth_method: "none" }).expect(201);
    authorization = { client_id: registered.body.client_id, redirect_uri: redirectUri, response_type: "code", code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256", resource };
  });
  afterEach(async () => { await rm(temporary, { recursive: true, force: true }); });
  it.each([0, 512, 513, 4096, 8192])("round-trips %i ASCII state bytes through consent and token exchange", async (size) => {
    const state = "s".repeat(size);
    const page = await request(app).get("/oauth/authorize").query({ ...authorization, state }).expect(200);
    expect(page.text).toContain('name="state" value="' + state + '"');
    const approved = await request(app).post("/oauth/authorize").type("form").send({ ...authorization, state, approval_secret: "test-approval" }).expect(303);
    const callback = new URL(approved.headers.location);
    expect(callback.origin + callback.pathname).toBe(redirectUri);
    expect(callback.searchParams.get("state")).toBe(state);
    await request(app).post("/oauth/token").type("form").send({ grant_type: "authorization_code", code: callback.searchParams.get("code"), client_id: authorization.client_id, redirect_uri: redirectUri, resource, code_verifier: verifier }).expect(200);
  });
  it("escapes reserved characters and preserves opaque state", async () => {
    const state = "x".repeat(1000) + String.fromCharCode(38, 60, 62, 34, 39, 43, 37, 32);
    const page = await request(app).get("/oauth/authorize").query({ ...authorization, state }).expect(200);
    expect(page.text).toContain("&amp;&lt;&gt;&quot;&#39;+% ");
    const approved = await request(app).post("/oauth/authorize").type("form").send({ ...authorization, state, approval_secret: "test-approval" }).expect(303);
    expect(new URL(approved.headers.location).searchParams.get("state")).toBe(state);
  });
  it("accepts percent-encoded form bodies beyond the old 16 KiB limit", async () => {
    const state = "%".repeat(8192);
    const body = new URLSearchParams({ ...authorization, state, approval_secret: "test-approval" }).toString();
    expect(Buffer.byteLength(body)).toBeGreaterThan(16 * 1024);
    // A maximally escaped state also expands the callback Location beyond Node's default 16 KiB response-header budget. Use a client with a larger budget for this parser-boundary test.
    const server = app.listen(0, "127.0.0.1");
    try {
      await once(server, "listening");
      const address = server.address();
      if (!address || typeof address === "string") throw new Error("Missing test port");
      const result = await new Promise<{ status?: number; location?: string }>((resolve, reject) => {
        const req = httpRequest({ hostname: "127.0.0.1", port: address.port, path: "/oauth/authorize", method: "POST", maxHeaderSize: 65536, headers: { "Content-Type": "application/x-www-form-urlencoded", "Content-Length": Buffer.byteLength(body) } }, (res) => { res.resume(); res.on("end", () => resolve({ status: res.statusCode, location: res.headers.location })); });
        req.on("error", reject); req.end(body);
      });
      expect(result.status).toBe(303);
      expect(new URL(result.location!).searchParams.get("state")).toBe(state);
    } finally { await new Promise<void>((resolve) => server.close(() => resolve())); }
  });
  it.each(["x".repeat(8193), String.fromCharCode(233).repeat(4097)])("rejects state over the UTF-8 byte limit", async (state) => {
    const response = await request(app).post("/oauth/authorize").type("form").send({ ...authorization, state, approval_secret: "test-approval" }).expect(400);
    expect(response.text).toBe("state is too long");
  });
  it("rejects oversized GET state and duplicate parameters", async () => {
    await request(app).get("/oauth/authorize").query({ ...authorization, state: "x".repeat(8193) }).expect(400, "state is too long");
    const query = new URLSearchParams(authorization); query.append("state", "a"); query.append("state", "b");
    await request(app).get("/oauth/authorize?" + query.toString()).expect(400, "Invalid state");
    query.set("approval_secret", "test-approval");
    await request(app).post("/oauth/authorize").type("form").send(query.toString()).expect(400, "Invalid state");
  });
  it("keeps approval, resource, redirect and PKCE checks enforced for long state", async () => {
    const data = { ...authorization, state: "x".repeat(4096) };
    await request(app).post("/oauth/authorize").type("form").send({ ...data, approval_secret: "wrong" }).expect(403);
    for (const change of [{ resource: "https://wrong.example/mcp" }, { redirect_uri: origin + "/a/other" }, { code_challenge_method: "plain" }]) {
      await request(app).post("/oauth/authorize").type("form").send({ ...data, ...change, approval_secret: "test-approval" }).expect(400);
    }
  });
  it.each([4096, 8192])("browser handoff preserves opaque %i-byte state without a redirect header", async (size) => {
    const state = String.fromCharCode(37, 38, 60, 62, 34, 39).repeat(Math.ceil(size / 6)).slice(0, size);
    const page = await request(app).get("/oauth/authorize").query(authorization).expect(200);
    expect(page.text).toContain('name="browser_handoff" value="1"');
    const approved = await request(app).post("/oauth/authorize").type("form").send({ ...authorization, state, browser_handoff: "1", approval_secret: "test-approval" }).expect(200);
    expect(approved.headers.location).toBeUndefined();
    expect(approved.headers["cache-control"]).toBe("no-store");
    expect(approved.headers["referrer-policy"]).toBe("no-referrer");
    expect(approved.headers["content-security-policy"]).toContain("form-action 'none'");
    expect(approved.headers["content-security-policy"]).toContain("default-src 'none'");
    expect(approved.text).not.toContain("test-approval");
    expect(approved.text).not.toContain("<script");
    const target = approved.text.match(/<a href="([^"]+)" rel="noreferrer">Continue<\/a>/)?.[1];
    expect(target).toBeDefined();
    expect(approved.text).toContain('content="0;url=' + target + '"');
    const callback = new URL(target!.replaceAll("&amp;", "&").replaceAll("&#39;", "'").replaceAll("&quot;", '"').replaceAll("&lt;", "<").replaceAll("&gt;", ">"));
    expect(callback.origin + callback.pathname).toBe(redirectUri);
    expect(callback.searchParams.get("state")).toBe(state);
    expect(callback.searchParams.get("iss")).toBe("https://gateway.example/");
    const tokenRequest = { grant_type: "authorization_code", code: callback.searchParams.get("code"), client_id: authorization.client_id, redirect_uri: redirectUri, resource, code_verifier: verifier };
    await request(app).post("/oauth/token").type("form").send(tokenRequest).expect(200);
    await request(app).post("/oauth/token").type("form").send(tokenRequest).expect(400);
  });
  it("enforces browser handoff approval and rejects invalid or repeated selectors", async () => {
    const data = { ...authorization, state: "s".repeat(4096), browser_handoff: "1" };
    await request(app).post("/oauth/authorize").type("form").send({ ...data, approval_secret: "wrong" }).expect(403);
    for (const change of [{ redirect_uri: origin + "/a/other" }, { resource: "https://wrong.example/mcp" }, { code_challenge_method: "plain" }, { state: "x".repeat(8193) }]) {
      const denied = await request(app).post("/oauth/authorize").type("form").send({ ...data, ...change, approval_secret: "test-approval" }).expect(400);
      expect(denied.text).not.toContain("http-equiv");
    }
    await request(app).post("/oauth/authorize").type("form").send({ ...data, browser_handoff: "0", approval_secret: "test-approval" }).expect(400, "Invalid browser_handoff");
    const duplicate = new URLSearchParams({ ...data, approval_secret: "test-approval" }); duplicate.append("browser_handoff", "1");
    await request(app).post("/oauth/authorize").type("form").send(duplicate.toString()).expect(400, "Invalid browser_handoff");
  });
  it("keeps a hard authorization form body bound", async () => {
    await request(app).post("/oauth/authorize").type("form").send("state=" + "x".repeat(65536)).expect(413);
  });
});

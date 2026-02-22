import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

// We need to prevent the main() from running when we import createServer
// So we import the module after mocking
let createServer: () => McpServer;

beforeEach(async () => {
  // Dynamically import to avoid main() running
  const mod = await import("../src/index.js");
  createServer = mod.createServer;
});

function mockFetch(
  status: number,
  body: unknown,
  options?: { headers?: Record<string, string> }
) {
  return vi.fn().mockResolvedValue({
    ok: status >= 200 && status < 300,
    status,
    json: () => Promise.resolve(body),
    text: () => Promise.resolve(JSON.stringify(body)),
    headers: new Map(Object.entries(options?.headers ?? {})),
  });
}

async function createTestClient(server: McpServer) {
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();

  const client = new Client({ name: "test-client", version: "1.0.0" });

  await server.connect(serverTransport);
  await client.connect(clientTransport);

  return client;
}

describe("sanitize_text", () => {
  let originalApiKey: string | undefined;

  beforeEach(() => {
    originalApiKey = process.env.PII_REDACTOR_API_KEY;
    process.env.PII_REDACTOR_API_KEY = "test-api-key";
  });

  afterEach(() => {
    if (originalApiKey !== undefined) {
      process.env.PII_REDACTOR_API_KEY = originalApiKey;
    } else {
      delete process.env.PII_REDACTOR_API_KEY;
    }
  });

  it("returns sanitized text and findings on success", async () => {
    const fetchMock = mockFetch(200, {
      sanitized: "My email is [EMAIL_0]",
      findings: [
        {
          type: "email",
          value: "test@example.com",
          start: 12,
          end: 28,
          confidence: 80,
          replacement: "[EMAIL_0]",
        },
      ],
    });
    vi.stubGlobal("fetch", fetchMock);

    const server = createServer();
    const client = await createTestClient(server);

    const result = await client.callTool({
      name: "sanitize_text",
      arguments: { text: "My email is test@example.com" },
    });

    expect(result.isError).toBeUndefined();
    const text = (result.content as Array<{ type: string; text: string }>)[0]
      .text;
    expect(text).toContain("My email is [EMAIL_0]");
    expect(text).toContain("Findings (1)");
    expect(text).toContain('email: "test@example.com"');
    expect(text).toContain("confidence: 80%");

    // Verify fetch was called with correct params
    expect(fetchMock).toHaveBeenCalledWith(
      "https://pii-redactor1.p.rapidapi.com/sanitize",
      expect.objectContaining({
        method: "POST",
        headers: expect.objectContaining({
          "X-RapidAPI-Key": "test-api-key",
          "X-RapidAPI-Host": "pii-redactor1.p.rapidapi.com",
        }),
      })
    );

    await client.close();
    await server.close();
  });

  it("passes entities filter when provided", async () => {
    const fetchMock = mockFetch(200, {
      sanitized: "text",
      findings: [],
    });
    vi.stubGlobal("fetch", fetchMock);

    const server = createServer();
    const client = await createTestClient(server);

    await client.callTool({
      name: "sanitize_text",
      arguments: {
        text: "My email is test@example.com",
        entities: ["email", "phone"],
      },
    });

    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body.entities).toEqual(["email", "phone"]);

    await client.close();
    await server.close();
  });

  it("passes default_country when provided", async () => {
    const fetchMock = mockFetch(200, {
      sanitized: "text",
      findings: [],
    });
    vi.stubGlobal("fetch", fetchMock);

    const server = createServer();
    const client = await createTestClient(server);

    await client.callTool({
      name: "sanitize_text",
      arguments: {
        text: "Call me at 07911 123456",
        default_country: "GB",
      },
    });

    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body.defaultCountry).toBe("GB");

    await client.close();
    await server.close();
  });

  it("handles 401 with helpful error message", async () => {
    vi.stubGlobal("fetch", mockFetch(401, { error: "Unauthorized" }));

    const server = createServer();
    const client = await createTestClient(server);

    const result = await client.callTool({
      name: "sanitize_text",
      arguments: { text: "test" },
    });

    expect(result.isError).toBe(true);
    const text = (result.content as Array<{ type: string; text: string }>)[0]
      .text;
    expect(text).toContain("Authentication failed");
    expect(text).toContain("rapidapi.com");

    await client.close();
    await server.close();
  });

  it("handles 429 rate limit", async () => {
    vi.stubGlobal("fetch", mockFetch(429, { error: "Rate limited" }));

    const server = createServer();
    const client = await createTestClient(server);

    const result = await client.callTool({
      name: "sanitize_text",
      arguments: { text: "test" },
    });

    expect(result.isError).toBe(true);
    const text = (result.content as Array<{ type: string; text: string }>)[0]
      .text;
    expect(text).toContain("Rate limit exceeded");

    await client.close();
    await server.close();
  });

  it("handles 500 server error", async () => {
    vi.stubGlobal(
      "fetch",
      mockFetch(500, { error: "Internal server error" })
    );

    const server = createServer();
    const client = await createTestClient(server);

    const result = await client.callTool({
      name: "sanitize_text",
      arguments: { text: "test" },
    });

    expect(result.isError).toBe(true);
    const text = (result.content as Array<{ type: string; text: string }>)[0]
      .text;
    expect(text).toContain("API error (500)");

    await client.close();
    await server.close();
  });

  it("reports no PII when findings are empty", async () => {
    vi.stubGlobal(
      "fetch",
      mockFetch(200, { sanitized: "Hello world", findings: [] })
    );

    const server = createServer();
    const client = await createTestClient(server);

    const result = await client.callTool({
      name: "sanitize_text",
      arguments: { text: "Hello world" },
    });

    const text = (result.content as Array<{ type: string; text: string }>)[0]
      .text;
    expect(text).toContain("Findings (0)");
    expect(text).toContain("No PII detected");

    await client.close();
    await server.close();
  });
});

describe("health_check", () => {
  let originalApiKey: string | undefined;

  beforeEach(() => {
    originalApiKey = process.env.PII_REDACTOR_API_KEY;
    process.env.PII_REDACTOR_API_KEY = "test-api-key";
  });

  afterEach(() => {
    if (originalApiKey !== undefined) {
      process.env.PII_REDACTOR_API_KEY = originalApiKey;
    } else {
      delete process.env.PII_REDACTOR_API_KEY;
    }
  });

  it("returns healthy status", async () => {
    vi.stubGlobal(
      "fetch",
      mockFetch(200, { status: "ok", version: "1.2.3" })
    );

    const server = createServer();
    const client = await createTestClient(server);

    const result = await client.callTool({
      name: "health_check",
      arguments: {},
    });

    expect(result.isError).toBeUndefined();
    const text = (result.content as Array<{ type: string; text: string }>)[0]
      .text;
    expect(text).toContain("healthy");
    expect(text).toContain("1.2.3");

    await client.close();
    await server.close();
  });

  it("handles API unavailable", async () => {
    vi.stubGlobal("fetch", mockFetch(503, { error: "Service unavailable" }));

    const server = createServer();
    const client = await createTestClient(server);

    const result = await client.callTool({
      name: "health_check",
      arguments: {},
    });

    expect(result.isError).toBe(true);
    const text = (result.content as Array<{ type: string; text: string }>)[0]
      .text;
    expect(text).toContain("health check failed");

    await client.close();
    await server.close();
  });
});

describe("missing API key", () => {
  it("fails with clear error when API key is missing", async () => {
    delete process.env.PII_REDACTOR_API_KEY;

    const server = createServer();
    const client = await createTestClient(server);

    const result = await client.callTool({
      name: "sanitize_text",
      arguments: { text: "test" },
    });

    // The error should propagate as an error result
    expect(result.isError).toBe(true);
    const text = (result.content as Array<{ type: string; text: string }>)[0]
      .text;
    expect(text).toContain("PII_REDACTOR_API_KEY");

    await client.close();
    await server.close();
  });
});

describe("tool listing", () => {
  beforeEach(() => {
    process.env.PII_REDACTOR_API_KEY = "test-api-key";
  });

  afterEach(() => {
    delete process.env.PII_REDACTOR_API_KEY;
  });

  it("lists both tools", async () => {
    const server = createServer();
    const client = await createTestClient(server);

    const tools = await client.listTools();
    const names = tools.tools.map((t) => t.name);
    expect(names).toContain("sanitize_text");
    expect(names).toContain("health_check");

    await client.close();
    await server.close();
  });

  it("sanitize_text has correct input schema", async () => {
    const server = createServer();
    const client = await createTestClient(server);

    const tools = await client.listTools();
    const sanitize = tools.tools.find((t) => t.name === "sanitize_text");
    expect(sanitize).toBeDefined();
    expect(sanitize!.inputSchema.properties).toHaveProperty("text");
    expect(sanitize!.inputSchema.properties).toHaveProperty("entities");
    expect(sanitize!.inputSchema.properties).toHaveProperty("default_country");

    await client.close();
    await server.close();
  });
});

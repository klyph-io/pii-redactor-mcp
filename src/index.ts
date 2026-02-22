#!/usr/bin/env node

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const RAPIDAPI_HOST = "pii-redactor1.p.rapidapi.com";
const BASE_URL = `https://${RAPIDAPI_HOST}`;

const VALID_ENTITIES = [
  "email",
  "phone",
  "credit_card",
  "ssn",
  "iban",
  "ip_address",
  "crypto_wallet",
] as const;

type EntityType = (typeof VALID_ENTITIES)[number];

interface SanitizeResponseBody {
  sanitized: string;
  findings: Array<{
    type: string;
    value: string;
    start: number;
    end: number;
    confidence: number;
    replacement: string;
  }>;
}

interface HealthResponseBody {
  status: string;
  version: string;
}

function getApiKey(): string {
  const key = process.env.PII_REDACTOR_API_KEY;
  if (!key) {
    throw new Error(
      "PII_REDACTOR_API_KEY environment variable is required. " +
        "Get your key at https://rapidapi.com/klyph-klyph-default/api/pii-redactor1"
    );
  }
  return key;
}

function formatFindings(
  findings: SanitizeResponseBody["findings"]
): string {
  if (findings.length === 0) return "No PII detected.";
  return findings
    .map(
      (f) =>
        `- ${f.type}: "${f.value}" → "${f.replacement}" (confidence: ${f.confidence}%)`
    )
    .join("\n");
}

export function createServer(): McpServer {
  const server = new McpServer({
    name: "pii-redactor",
    version: "1.0.0",
  });

  server.registerTool(
    "sanitize_text",
    {
      title: "Sanitize Text",
      description:
        "Redact personally identifiable information (PII) from text. " +
        "Detects and replaces emails, phone numbers, credit cards, SSNs, IBANs, IP addresses, and crypto wallets.",
      inputSchema: {
        text: z
          .string()
          .min(1)
          .describe("The text to scan for PII and redact"),
        entities: z
          .array(z.enum(VALID_ENTITIES))
          .optional()
          .describe(
            "Specific entity types to detect. If omitted, all types are detected. " +
              "Valid: email, phone, credit_card, ssn, iban, ip_address, crypto_wallet"
          ),
        default_country: z
          .string()
          .length(2)
          .optional()
          .describe(
            "Two-letter country code for phone number detection (e.g. US, GB, FR). Defaults to US."
          ),
      },
    },
    async ({ text, entities, default_country }) => {
      const apiKey = getApiKey();

      const body: Record<string, unknown> = { text };
      if (entities) body.entities = entities;
      if (default_country) body.defaultCountry = default_country;

      const response = await fetch(`${BASE_URL}/sanitize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-RapidAPI-Key": apiKey,
          "X-RapidAPI-Host": RAPIDAPI_HOST,
        },
        body: JSON.stringify(body),
      });

      if (!response.ok) {
        const errorText = await response.text().catch(() => "Unknown error");
        if (response.status === 401) {
          return {
            content: [
              {
                type: "text" as const,
                text: "Authentication failed. Please check your PII_REDACTOR_API_KEY. Get a key at https://rapidapi.com/klyph-klyph-default/api/pii-redactor1",
              },
            ],
            isError: true,
          };
        }
        if (response.status === 429) {
          return {
            content: [
              {
                type: "text" as const,
                text: "Rate limit exceeded. Please wait a moment and try again, or upgrade your plan at https://rapidapi.com/klyph-klyph-default/api/pii-redactor1",
              },
            ],
            isError: true,
          };
        }
        return {
          content: [
            {
              type: "text" as const,
              text: `API error (${response.status}): ${errorText}`,
            },
          ],
          isError: true,
        };
      }

      const data = (await response.json()) as SanitizeResponseBody;

      const output = [
        "**Sanitized text:**",
        data.sanitized,
        "",
        `**Findings (${data.findings.length}):**`,
        formatFindings(data.findings),
      ].join("\n");

      return {
        content: [{ type: "text" as const, text: output }],
      };
    }
  );

  server.registerTool(
    "health_check",
    {
      title: "Health Check",
      description:
        "Check if the PII Redactor API is available and responding.",
    },
    async () => {
      const apiKey = getApiKey();

      const response = await fetch(`${BASE_URL}/health`, {
        headers: {
          "X-RapidAPI-Key": apiKey,
          "X-RapidAPI-Host": RAPIDAPI_HOST,
        },
      });

      if (!response.ok) {
        return {
          content: [
            {
              type: "text" as const,
              text: `API health check failed (${response.status})`,
            },
          ],
          isError: true,
        };
      }

      const data = (await response.json()) as HealthResponseBody;
      return {
        content: [
          {
            type: "text" as const,
            text: `PII Redactor API is healthy. Status: ${data.status}, Version: ${data.version}`,
          },
        ],
      };
    }
  );

  return server;
}

async function main() {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("PII Redactor MCP Server running on stdio");
}

// Only run when executed directly (not when imported in tests)
const isMainModule =
  process.argv[1] &&
  import.meta.url === `file://${process.argv[1]}`;

if (isMainModule) {
  main().catch((error) => {
    console.error("Fatal error:", error);
    process.exit(1);
  });
}

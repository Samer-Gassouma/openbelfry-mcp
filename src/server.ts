/** MCP server wiring and transports (stdio default, optional Streamable HTTP). */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { createServer as createHttpServer } from "node:http";
import { registerAuthTools } from "./tools/authTools.js";
import { registerContextTools } from "./tools/contextTools.js";

export const SERVER_NAME = "openbelfry-mcp";
export const SERVER_VERSION = "0.1.0";

export function createMcpServer(): McpServer {
  const server = new McpServer(
    { name: SERVER_NAME, version: SERVER_VERSION },
    {
      instructions:
        "OpenBelfry MCP: 6 grounded context tools (get_architecture, get_repo_map, get_auth_flow, get_api_endpoints, search_docs, get_feature_recipe) and 4 Belfry auth tools (connect_belfry plus fail-closed whoami, check_pass, export_data_csv). Authenticated tools fail closed until `openbelfry-mcp setup --belfry <domain>` completes the browser sign-in and saves a session.",
    },
  );
  registerContextTools(server);
  registerAuthTools(server);
  return server;
}

export async function startStdioServer(): Promise<void> {
  const server = createMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

export interface HttpServerOptions {
  port?: number;
  host?: string;
}

export interface RunningHttpServer {
  port: number;
  url: string;
  close: () => Promise<void>;
}

/**
 * Stateless Streamable HTTP transport at POST/GET/DELETE /mcp.
 * Each request gets a fresh McpServer + transport (no session state is kept).
 */
export async function startHttpServer(options: HttpServerOptions = {}): Promise<RunningHttpServer> {
  const requestedPort = options.port ?? 3456;
  const host = options.host ?? "127.0.0.1";

  const httpServer = createHttpServer(async (req, res) => {
    try {
      const pathname = req.url ? new URL(req.url, `http://${req.headers.host ?? host}`).pathname : "";
      if (pathname !== "/mcp" && pathname !== "/") {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Not found. MCP endpoint is /mcp." }));
        return;
      }
      if (req.method !== "POST" && req.method !== "GET" && req.method !== "DELETE") {
        res.writeHead(405, { "Content-Type": "application/json", Allow: "GET, POST, DELETE" });
        res.end(JSON.stringify({ error: "Method not allowed" }));
        return;
      }

      let parsedBody: unknown;
      if (req.method === "POST") {
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        }
        const raw = Buffer.concat(chunks).toString("utf8");
        if (raw.trim()) {
          try {
            parsedBody = JSON.parse(raw);
          } catch {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Invalid JSON body" }));
            return;
          }
        }
      }

      const server = createMcpServer();
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });
      res.on("close", () => {
        void transport.close().catch(() => undefined);
        void server.close().catch(() => undefined);
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, parsedBody);
    } catch (error) {
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: (error as Error).message }));
      } else {
        res.end();
      }
    }
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error) => {
      httpServer.off("listening", onListening);
      reject(error);
    };
    const onListening = () => {
      httpServer.off("error", onError);
      resolve();
    };
    httpServer.once("error", onError);
    httpServer.once("listening", onListening);
    httpServer.listen(requestedPort, host);
  });

  const address = httpServer.address();
  const actualPort =
    typeof address === "object" && address !== null ? address.port : requestedPort;
  return {
    port: actualPort,
    url: `http://${host}:${actualPort}/mcp`,
    close: () =>
      new Promise<void>((resolve) => {
        httpServer.close(() => resolve());
        httpServer.closeAllConnections?.();
      }),
  };
}

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDirectory } from "../src/scanner.js";

/** Lines on which MCP-008 reports a file. */
function reported(name: string, content: string): number[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mdg-local-"));
  try {
    fs.writeFileSync(path.join(dir, name), content, "utf8");
    return scanDirectory({ targetDir: dir, ruleIds: ["MCP-008"] }).findings.map((f) => f.line);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const compose = (...service: string[]) =>
  ["services:", "  mcp:", "    image: acme/mcp-server:1.4.0", "    command: --transport http --host 0.0.0.0", ...service.map((l) => `    ${l}`)].join("\n") + "\n";

test("MCP-008 ignores a container whose ports are published on this machine only", () => {
  const local: string[][] = [
    ["ports:", '  - "127.0.0.1:8000:8000"'],
    ["ports:", '- "127.0.0.1:8000:8000"  # only here'],
    ['ports: ["127.0.0.1:8000:8000", "[::1]:8000:8000"]'],
    ["ports:", "  - '${BIND:-127.0.0.1}:${PORT:-8000}:8000'"],
    ["ports:", "  # the inspector", "  - target: 8000", "    published: 8000", "    host_ip: 127.0.0.1"],
    ["ports:", "  - 127.0.0.1:8000:8000/tcp", "environment:", "  - HOST=0.0.0.0", "network_mode: bridge"]
  ];
  for (const service of local) assert.deepEqual(reported("compose.yaml", compose(...service)), [], service.join("\n"));
  const others = compose('ports: ["127.0.0.1:8000:8000"]') + '  redis:\n    image: redis:8\n    ports: ["6379:6379"]\nvolumes:\n  cache:\n';
  assert.deepEqual(reported("compose.yaml", others), []);
});

test("MCP-008 still reports a container that others can reach, or whose ports cannot be read", () => {
  const open: string[][] = [
    [],
    ["ports:", '  - "8000:8000"'],
    ["ports:", '  - "8000"'],
    ["ports:", '  - "0.0.0.0:8000:8000"'],
    ["ports:", '  - "192.168.0.4:8000:8000"'],
    ["ports:", '  - "127.0.0.1:8000:8000"', '  - "9000:9000"'],
    ["ports:", '  - "${BIND}:8000:8000"'],
    ["ports:", '  - "${BIND:-0.0.0.0}:8000:8000"'],
    ["ports:", "  - target: 8000", "    published: 8000"],
    ["ports:", "  - target: 8000", "    host_ip: 127.0.0.1", "  - target: 9000", "    published: 9000"],
    ["ports: *local"],
    ["ports: []"],
    ["ports:", '  - "127.0.0.1:8000:8000"', "network_mode: host"],
    ["ports:", '  - "127.0.0.1:8000:8000"', "extends:", "  file: base.yaml", "  service: mcp"],
    ["<<: *base", "ports:", '  - "127.0.0.1:8000:8000"'],
    ["ports:", '  - "127.0.0.1:8000:8000"', "labels:", "  - traefik.enable=true"],
    ["# ports:", '#   - "127.0.0.1:8000:8000"'],
    ["ports:", '  # - "127.0.0.1:8000:8000"', '  - "8000:8000"'],
    ["expose:", '  - "127.0.0.1:8000:8000"']
  ];
  for (const service of open) assert.deepEqual(reported("compose.yaml", compose(...service)), [4], service.join("\n"));
  // The ports of a neighbour say nothing about this service.
  const neighbour = compose() + '  other:\n    image: x\n    ports: ["127.0.0.1:1:1"]\n';
  assert.deepEqual(reported("compose.yaml", neighbour), [4]);
  const anchored = compose('ports: ["127.0.0.1:8000:8000"]').replace("mcp:\n", "mcp: &mcp\n") + "  open:\n    <<: *mcp\n    ports: [\"8000:8000\"]\n";
  assert.deepEqual(reported("compose.yaml", anchored), [4]);
  // Not a compose file: `ports` means nothing here.
  const workflow = 'jobs:\n  mcp:\n    command: serve --host 0.0.0.0\n    ports: ["127.0.0.1:8000:8000"]\n';
  assert.deepEqual(reported("ci.yaml", workflow), [3]);
});

test("MCP-008 reads the published ports of docker run", () => {
  const run = (options: string) => reported("start.sh", `#!/bin/sh\ndocker run --rm ${options} acme/mcp --host 0.0.0.0\n`);
  for (const options of ["-p 127.0.0.1:8000:8000", '--publish="127.0.0.1:8000:8000" -it', "-p 127.0.0.1:8000:8000 \\\n  -e LOG=1 \\\n "])
    assert.deepEqual(run(options), [], options);
  for (const options of ["", "-p 8000:8000", "-p 127.0.0.1:8000:8000 -p 9000:9000", "-p 127.0.0.1:8000:8000 -P", "-p 127.0.0.1:8000:8000 --network host", "-p $BIND:8000:8000"])
    assert.deepEqual(run(options), [2], options);
  assert.deepEqual(reported("start.sh", "docker run -p 127.0.0.1:1:1 x && acme-mcp --host 0.0.0.0\n"), [1]);
});

test("MCP-008 ignores development servers for web pages in files that are not about MCP", () => {
  const scripts = (dev: string, dependency = "vite") =>
    JSON.stringify({ name: "site", scripts: { dev }, dependencies: { [dependency]: "^7.0.0" } }, null, 2);
  const pages = [
    "vite --host 0.0.0.0",
    "cross-env NODE_ENV=development npx -y vite@7 dev --host 0.0.0.0",
    "npm run build:css && pnpm exec vite --host=0.0.0.0 --port 80",
    "storybook dev -p 6006 --host 0.0.0.0",
    "ng serve --host 0.0.0.0"
  ];
  for (const dev of pages) assert.deepEqual(reported("package.json", scripts(dev)), [], dev);
  const config = "export default { server: { host: process.env.DEV_HOST || '0.0.0.0' } };\n";
  assert.deepEqual(reported("vite.config.ts", config), []);

  const servers = [
    "node server.js --host 0.0.0.0",
    "vite build && node server.js --host 0.0.0.0",
    "vite --host 0.0.0.0 & node server.js --host 0.0.0.0",
    "vite build --host 0.0.0.0",
    'concurrently "vite --host 0.0.0.0" "node server.js --host 0.0.0.0"',
    "my-vite --host 0.0.0.0",
    "uvicorn app:app --host 0.0.0.0"
  ];
  for (const dev of servers) assert.deepEqual(reported("package.json", scripts(dev)), [4], dev);
  // These can serve MCP from the same port.
  assert.deepEqual(reported("package.json", scripts("vite --host 0.0.0.0", "vite-plugin-mcp")), [4]);
  assert.deepEqual(reported("vite.config.ts", `import mcp from "vite-plugin-mcp";\n${config}`), [2]);
  assert.deepEqual(reported("server.config.ts", config), [1]);
});

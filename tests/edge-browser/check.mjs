import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { chromium, firefox, webkit } from "playwright";

const corpus = JSON.parse(await readFile(new URL("../fixtures/edge-browser.json", import.meta.url), "utf8"));
const pagePath = "/fixture/index.html";
const engines = { chromium, firefox, webkit };
const selected = process.argv.slice(2);
for (const name of selected) assert.ok(Object.hasOwn(engines, name), `Unknown engine: ${name}`);
for (const [name, engine] of Object.entries(engines)) {
  if (selected.length > 0 && !selected.includes(name)) continue;
  const executablePath = name === "chromium" ? process.env.EDGE_TEST_CHROMIUM : undefined;
  const browser = await engine.launch({ executablePath });
  try {
    console.log(`${name} ${browser.version()}`);
    for (const fixture of corpus) {
      const loaded = new Set();
      const pageBody = Buffer.from(`${fixture.bom ? "\uFEFF" : ""}<!doctype html>${fixture.html}${"x".repeat(fixture.padding ?? 0)}${fixture.tail ?? ""}`);
      const server = createServer((request, response) => {
        if (request.url === pagePath) {
          response.writeHead(200, {
            "Content-Type": fixture.contentType ?? "text/html; charset=utf-8",
            "Content-Length": pageBody.length,
          });
          return response.end(pageBody);
        }
        if (request.url?.endsWith(".js")) {
          loaded.add(request.url);
          response.writeHead(200, { "Content-Type": "application/javascript" });
          return response.end("/* inert fixture */");
        }
        response.writeHead(404);
        return response.end();
      });
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      const origin = `http://127.0.0.1:${server.address().port}`;
      const pageUrl = origin + pagePath;
      const context = await browser.newContext({ serviceWorkers: "block" });
      try {
        // Only the in-process loopback fixture server can receive requests.
        await context.route("**/*", (route) =>
          new URL(route.request().url()).origin === origin ? route.continue() : route.abort(),
        );
        const page = await context.newPage();
        await page.goto(pageUrl, { waitUntil: "load", timeout: 10_000 });
        const observed = await page.evaluate(() => {
          const path = (url) => new URL(url, document.baseURI).pathname;
          const external = [];
          const inline = [];
          const inspect = (root) => {
            for (const element of root.querySelectorAll("script, template")) {
              if (element.localName === "template") inspect(element.content);
              else if (element.hasAttribute("src")) external.push(path(element.getAttribute("src")));
              else inline.push(element.textContent);
            }
          };
          inspect(document);
          return { base: path(document.baseURI), encoding: document.characterSet, external, inline };
        });
        const label = `${name}/${fixture.name}`;
        assert.equal(observed.encoding, "UTF-8", label);
        assert.equal(observed.base, fixture.base, label);
        assert.deepEqual(observed.external.sort(), [...fixture.external].sort(), label);
        assert.deepEqual(observed.inline.sort(), [...fixture.inline].sort(), label);
        assert.deepEqual([...loaded].sort(), [...fixture.loaded].sort(), label);
        console.log(`  ${fixture.name} ok`);
      } finally {
        try {
          await context.close();
        } finally {
          await new Promise((resolve) => server.close(resolve));
        }
      }
    }
  } finally {
    await browser.close();
  }
}

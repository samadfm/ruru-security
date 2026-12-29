// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Choose Protection page still exists under
// console/src/pages, App.svelte still imports and renders it, and the page
// still imports ruruApi and existing modules from lib/api, lib/catalog and
// lib/ui. Fails if the page file, the App.svelte reference, or an import is removed.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const page = path.join(root, "src/pages/ChooseProtectionPage.svelte");
const app = path.join(root, "src/App.svelte");

assert.ok(
  fs.existsSync(page),
  "console/src/pages/ChooseProtectionPage.svelte must exist so the Choose Protection page is reachable",
);

const appSrc = fs.readFileSync(app, "utf8");
assert.ok(
  appSrc.includes(
    "import ChooseProtectionPage from './pages/ChooseProtectionPage.svelte';",
  ),
  "App.svelte must import ChooseProtectionPage from ./pages/ChooseProtectionPage.svelte",
);
assert.ok(
  appSrc.includes("<ChooseProtectionPage"),
  "App.svelte must render ChooseProtectionPage so the Choose Protection page is reachable",
);

const pageSrc = fs.readFileSync(page, "utf8");
assert.match(
  pageSrc,
  /import \{ ruruApi, type ApiClient, type ApiPolicy \} from '\.\.\/lib\/api';/,
  "Choose Protection page must import ruruApi from ../lib/api",
);
assert.ok(
  fs.existsSync(path.join(root, "src/lib/api.ts")),
  "console/src/lib/api.ts must exist",
);

assert.match(
  pageSrc,
  /import \{ MODULE_CATALOG \} from '\.\.\/lib\/catalog';/,
  "Choose Protection page must import MODULE_CATALOG from ../lib/catalog",
);
assert.ok(
  fs.existsSync(path.join(root, "src/lib/catalog.ts")),
  "console/src/lib/catalog.ts must exist",
);

assert.match(
  pageSrc,
  /import \{ Button, Card, Table \} from '\.\.\/lib\/ui';/,
  "Choose Protection page must import UI components from ../lib/ui",
);

for (const component of ["Button", "Card", "Table"]) {
  assert.ok(
    fs.existsSync(path.join(root, "src/lib/ui", `${component}.svelte`)),
    `console/src/lib/ui/${component}.svelte must exist`,
  );
}

console.log("test-6500-choose-protection-page-imports: PASS");

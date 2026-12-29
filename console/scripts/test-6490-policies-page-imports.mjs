// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the policies page imports ruruApi and existing UI components.
// Fails if PoliciesPage.svelte stops importing ruruApi or an imported component is removed.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const pageFile = path.join(root, "src/pages/PoliciesPage.svelte");

assert.ok(
  fs.existsSync(pageFile),
  "console/src/pages/PoliciesPage.svelte must exist",
);

const page = fs.readFileSync(pageFile, "utf8");

assert.match(
  page,
  /import \{ ruruApi, type ApiClient, type ApiPolicy \} from '\.\.\/lib\/api';/,
  "Policies page must import ruruApi from ../lib/api",
);
assert.ok(
  fs.existsSync(path.join(root, "src/lib/api.ts")),
  "console/src/lib/api.ts must exist",
);

assert.match(
  page,
  /import \{ Badge, Button, Card, PageHeader, Table \} from '\.\.\/lib\/ui';/,
  "Policies page must import UI components from ../lib/ui",
);

for (const component of ["Badge", "Button", "Card", "PageHeader", "Table"]) {
  assert.ok(
    fs.existsSync(path.join(root, "src/lib/ui", `${component}.svelte`)),
    `console/src/lib/ui/${component}.svelte must exist`,
  );
}

assert.match(
  page,
  /import \{ MODULE_CATALOG \} from '\.\.\/lib\/catalog';/,
  "Policies page must import MODULE_CATALOG from ../lib/catalog",
);
assert.ok(
  fs.existsSync(path.join(root, "src/lib/catalog.ts")),
  "console/src/lib/catalog.ts must exist",
);

console.log("test-6490-policies-page-imports: PASS");

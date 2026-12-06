import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  computeThemeEtag,
  parseThemeManifest,
  prepareThemePublishPayload,
  validateThemePackage,
} from '@ferqora/theme-sdk';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const themeDir = path.resolve(__dirname, '..');

test('theme-starter manifest and configuration validate cleanly and produce publish payload', async () => {
  const manifest = parseThemeManifest(
    fs.readFileSync(path.join(themeDir, 'theme.json'), 'utf8')
  );
  const config = JSON.parse(
    fs.readFileSync(path.join(themeDir, 'theme.config.json'), 'utf8')
  );

  const outcome = validateThemePackage(manifest, config);
  assert.equal(outcome.valid, true, JSON.stringify(outcome.errors));
  assert.equal(outcome.errors.length, 0);

  const payload = prepareThemePublishPayload(manifest, config);
  assert.equal(payload.theme_id, manifest.theme_id);
  const etag = await computeThemeEtag(manifest, config);
  assert.match(etag, /^[0-9a-f]{64}$/);
});

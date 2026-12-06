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

const manifest = parseThemeManifest(
  fs.readFileSync(path.join(themeDir, 'theme.json'), 'utf8')
);
const config = JSON.parse(
  fs.readFileSync(path.join(themeDir, 'theme.config.json'), 'utf8')
);

const result = validateThemePackage(manifest, config);
if (!result.valid) {
  console.error('Theme validation FAILED:');
  for (const err of result.errors) {
    console.error(`  [ERROR] ${err.code} (${err.path}): ${err.message}`);
  }
  process.exit(1);
}

const etag = await computeThemeEtag(manifest, config);
if (process.argv.includes('--emit-payload')) {
  const payload = prepareThemePublishPayload(manifest, config);
  console.log(JSON.stringify(payload, null, 2));
} else {
  console.log(
    JSON.stringify(
      {
        valid: true,
        theme_id: manifest.theme_id,
        theme_version: manifest.theme_version,
        etag,
        warnings: result.warnings,
      },
      null,
      2
    )
  );
}

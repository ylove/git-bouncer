// Packages whose install scripts are well known and expected (native binaries, prebuilt downloads).
// Only trusted when the package really came from the npm registry. Additions need a reason.
export const KNOWN_INSTALL_SCRIPTS = new Set([
  'esbuild', 'sharp', '@swc/core', 'puppeteer', 'bcrypt', 'sqlite3', 'better-sqlite3', 'canvas', 'node-sass',
  'protobufjs', 'core-js', 'core-js-pure', 'es5-ext', 'vue-demi', 'husky', 'nodemon', 'electron', '@prisma/client', 'prisma',
  '@prisma/engines', '@parcel/watcher', 'cypress', 'lefthook', 'msw', 'unrs-resolver', '@biomejs/biome', 'fsevents',
  'node-gyp', 'grpc', '@grpc/grpc-js', 'deasync', 'utf-8-validate', 'bufferutil', 'cpu-features', 'ssh2', 'leveldown',
  'workerd', '@sentry/cli', 'nx', 'playwright', 'playwright-core', 'spawn-sync', 'iltorb', 'nice-napi', 'argon2',
])

export const KNOWN_PY_INDEXES = /^https:\/\/(download\.pytorch\.org|pypi\.nvidia\.com|data\.pyg\.org)\//

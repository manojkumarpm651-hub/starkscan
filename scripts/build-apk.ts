import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const androidDir = path.join(rootDir, 'android');
const outDir = path.join(rootDir, 'dist-desktop');

function main(): void {
  if (!fs.existsSync(path.join(rootDir, 'dist', 'index.html'))) {
    throw new Error('dist/index.html not found. Run npm run build first.');
  }
  if (!fs.existsSync(androidDir)) {
    throw new Error('android/ directory missing. Run npx cap add android first.');
  }

  console.log('Syncing web bundle into Capacitor Android project...');
  const capCli = path.join(rootDir, 'node_modules', '@capacitor', 'cli', 'bin', 'capacitor');
  execFileSync('bun', [capCli, 'sync', 'android'], { cwd: rootDir, stdio: 'inherit' });

  const gradlew = process.platform === 'win32' ? 'gradlew.bat' : './gradlew';
  const gradlePath = path.join(androidDir, gradlew);
  if (!fs.existsSync(gradlePath)) {
    throw new Error(`Gradle wrapper not found at ${gradlePath}`);
  }

  console.log('Building Android APK via Gradle...');
  try {
    execFileSync(gradlePath, ['assembleDebug'], { cwd: androidDir, stdio: 'inherit' });
  } catch (err) {
    throw new Error(
      `Gradle build failed. Ensure Java JDK 17+ and Android SDK (ANDROID_HOME) are installed, or run the GitHub Actions workflow (.github/workflows/build-packages.yml). Original error: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  const builtApk = path.join(androidDir, 'app', 'build', 'outputs', 'apk', 'debug', 'app-debug.apk');
  if (!fs.existsSync(builtApk)) {
    throw new Error(`Expected APK not found at ${builtApk}`);
  }

  fs.mkdirSync(outDir, { recursive: true });
  const targetApk = path.join(outDir, 'starkscan-android.apk');
  fs.copyFileSync(builtApk, targetApk);

  const bytes = fs.readFileSync(targetApk);
  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
  fs.writeFileSync(`${targetApk}.sha256`, `${sha256}  starkscan-android.apk\n`, 'utf-8');

  const sizeMB = (bytes.length / (1024 * 1024)).toFixed(2);
  console.log(`Built ${targetApk} (${sizeMB} MB, SHA-256: ${sha256})`);
}

main();

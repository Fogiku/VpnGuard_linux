The SHA-256 fallback uses @noble/hashes 2.0.1 (MIT, see noble-hashes.LICENSE.txt). It runs only in browsers without SubtleCrypto. Web Crypto provides the random bytes in both modes. No CDN is contacted at runtime.

To reproduce the ES module, use a temporary directory with npm and Node 24.

```sh
npm install --ignore-scripts --no-audit --no-fund --save-exact @noble/hashes@2.0.1 esbuild@0.25.12
echo "export { sha256 } from '@noble/hashes/sha2.js';" | ./node_modules/.bin/esbuild --bundle --platform=browser --target=es2020 --format=esm --minify --outfile=sha256.js
sed -i '1i// @noble/hashes 2.0.1, SHA-256 only. MIT license in noble-hashes.LICENSE.txt.' sha256.js
cp node_modules/@noble/hashes/LICENSE noble-hashes.LICENSE.txt
```

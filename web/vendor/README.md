The SHA-256 fallback uses @noble/hashes 2.0.1 (MIT, see noble-hashes.LICENSE.txt). It runs only in browsers without SubtleCrypto. Web Crypto provides the random bytes in both modes. No CDN is contacted at runtime.

To reproduce the ES module, use a temporary directory with npm and Node 24.

```sh
npm install --ignore-scripts --no-audit --no-fund --save-exact @noble/hashes@2.0.1 esbuild@0.25.12
echo "export { sha256 } from '@noble/hashes/sha2.js';" | ./node_modules/.bin/esbuild --bundle --platform=browser --target=es2020 --format=esm --minify --outfile=sha256.js
sed -i '1i// @noble/hashes 2.0.1, SHA-256 only. MIT license in noble-hashes.LICENSE.txt.' sha256.js
cp node_modules/@noble/hashes/LICENSE noble-hashes.LICENSE.txt
```

The session-keys.js module for temporary connections uses @noble/curves and
@noble/hashes 2.0.1 (MIT). Reproduce in an empty directory with Node 24.

```sh
npm install --ignore-scripts --no-audit --no-fund --save-exact @noble/curves@2.0.1 @noble/hashes@2.0.1 esbuild@0.25.12
cat > bundle.js <<'JS'
export {ed25519,x25519} from '@noble/curves/ed25519.js';
export {sha256} from '@noble/hashes/sha2.js';
export {hkdf} from '@noble/hashes/hkdf.js';
export {hmac} from '@noble/hashes/hmac.js';
JS
node_modules/.bin/esbuild bundle.js --bundle --platform=browser --target=es2020 --format=esm --minify >session-keys.js
```

The owner confirmation module uses TweetNaCl.js 1.0.3 (public domain,
see tweetnacl.LICENSE.txt). Reproduce from an empty directory with Node 24.

```sh
npm install --ignore-scripts --no-audit --no-fund --save-exact tweetnacl@1.0.3 esbuild@0.25.12
echo "import nacl from 'tweetnacl';export const box=nacl.box;" | node_modules/.bin/esbuild --bundle --platform=browser --target=es2020 --format=esm --minify > nacl-box.js
```

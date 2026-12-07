const test = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const { analyzeURL, scanURL, analyzeImage, detectAppendedData, scanBytesForURLs } = require('../server');

const asBase64 = buffer => buffer.toString('base64');
function jpegFixture(scanData = Buffer.alloc(16, 0x55), appPayload = null) {
    const appSegment = appPayload ? Buffer.concat([Buffer.from([0xff, 0xe1, (appPayload.length + 2) >> 8, (appPayload.length + 2) & 0xff]), appPayload]) : Buffer.alloc(0);
    const frame = Buffer.from([0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00]);
    const scan = Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00]);
    return Buffer.concat([Buffer.from([0xff, 0xd8]), appSegment, frame, scan, scanData, Buffer.from([0xff, 0xd9])]);
}
function crc32(buffer) {
    let crc = 0xffffffff;
    for (const byte of buffer) {
        crc ^= byte;
        for (let bit = 0; bit < 8; bit++) crc = (crc & 1) ? (0xedb88320 ^ (crc >>> 1)) : (crc >>> 1);
    }
    return (crc ^ 0xffffffff) >>> 0;
}
function pngChunk(type, data) {
    const typeBytes = Buffer.from(type);
    const length = Buffer.alloc(4); length.writeUInt32BE(data.length);
    const checksum = Buffer.alloc(4); checksum.writeUInt32BE(crc32(Buffer.concat([typeBytes, data])));
    return Buffer.concat([length, typeBytes, data, checksum]);
}
function pngFixture() {
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(1, 0); ihdr.writeUInt32BE(1, 4); ihdr[8] = 8; ihdr[9] = 6;
    const rawPixel = zlib.deflateSync(Buffer.from([0, 255, 0, 0, 255]));
    return Buffer.concat([Buffer.from([137,80,78,71,13,10,26,10]), pngChunk('IHDR', ihdr), pngChunk('IDAT', rawPixel), pngChunk('IEND', Buffer.alloc(0))]);
}

test('compressed photo entropy does not create an image threat verdict', () => {
    const photo = jpegFixture(Buffer.alloc(80_000, 0x54));
    const result = analyzeImage({ fileName: 'photo.jpg', fileSize: photo.length, base64Image: asBase64(photo), mimeType: 'image/jpeg' });
    assert.equal(result.verdict, 'SAFE');
    assert.ok(!result.reasons.some(reason => /entropy/i.test(reason)));
});

test('ordinary Adobe XMP namespace URLs are not treated as embedded threats', () => {
    const xmp = Buffer.from('http://ns.adobe.com/xap/1.0/');
    const jpeg = jpegFixture(Buffer.alloc(8, 0x55), xmp);
    assert.deepEqual(scanBytesForURLs(jpeg), []);
    const result = analyzeImage({ fileName: 'photo.jpg', fileSize: 4000, base64Image: asBase64(jpeg), mimeType: 'image/jpeg' });
    assert.equal(result.verdict, 'SAFE');
    assert.ok(!result.reasons.some(reason => /URL found inside EXIF|embedded in image/i.test(reason)));
});

test('other common RDF, SVG, and IPTC namespace hosts are ignored in image bytes', () => {
    const data = Buffer.from([
        'http://ns.adobe.com/xap/1.0/', 'http://www.w3.org/2000/svg',
        'http://purl.org/dc/elements/1.1/', 'http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/',
    ].join(' '));
    assert.deepEqual(scanBytesForURLs(data), []);
});

test('filename phrases use boundaries and filename-only scores stay below danger', () => {
    for (const fileName of ['hotpink.png', 'syntax.png']) {
        assert.equal(analyzeImage({ fileName, fileSize: 5000 }).score, 0);
    }
    const invoice = analyzeImage({ fileName: 'invoice.png', fileSize: 5000 });
    assert.equal(invoice.verdict, 'SAFE');
    assert.ok(invoice.score < 40);
    const multiple = analyzeImage({ fileName: 'malware-invoice-urgent.png', fileSize: 5000 });
    assert.ok(multiple.score < 40);
});

test('JPEG trailing bytes are detected after the EOI marker even when payload contains FF bytes', () => {
    const payload = Buffer.alloc(5000, 0x41);
    for (let i = 1; i < payload.length; i += 17) payload[i] = 0xff;
    const jpeg = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xd9]), payload]);
    const result = detectAppendedData(jpeg);
    assert.equal(result.found, true);
    assert.equal(result.type, 'JPEG');
    assert.equal(result.bytes, payload.length);
});

test('small JPEG polyglot payload after EOI is flagged', () => {
    const polyglot = Buffer.concat([jpegFixture(), Buffer.from('MZ')]);
    const result = analyzeImage({ fileName: 'photo.jpg', fileSize: polyglot.length, base64Image: asBase64(polyglot), mimeType: 'image/jpeg' });
    assert.equal(result.verdict, 'DANGER');
    assert.ok(result.reasons.some(reason => /Hidden data appended after JPEG EOF marker/.test(reason)));
});

test('tiny GIFs skip LSB analysis and stay below danger threshold', () => {
    const gif = Buffer.from('GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\x21\xf9\x04\x01\x00\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;', 'binary');
    const result = analyzeImage({ fileName: 'pixel.gif', fileSize: gif.length, base64Image: asBase64(gif), mimeType: 'image/gif' });
    assert.equal(result.verdict, 'SAFE');
    assert.ok(result.score < 40);
    assert.ok(!result.reasons.some(reason => /LSB/i.test(reason)));
});

test('active SVG content gets an explicit critical finding', () => {
    const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(1)</script></svg>');
    const result = analyzeImage({ fileName: 'icon.svg', fileSize: svg.length, base64Image: asBase64(svg), mimeType: 'image/svg+xml' });
    assert.equal(result.verdict, 'DANGER');
    assert.ok(result.reasons.some(reason => /Active SVG content detected/i.test(reason)));
});

test('typosquatting is a warning and known-good black.com and stack.com are not critical', () => {
    assert.equal(analyzeURL('https://black.com').verdict, 'SAFE');
    assert.equal(analyzeURL('https://stack.com').verdict, 'SAFE');
    const typo = analyzeURL('https://paypa1.com');
    assert.ok(typo.details.some(detail => /Possible typosquatting/.test(detail.label) && detail.severity === 'high'));
});

test('two-level suffixes are parsed correctly and public suffixes are not whitelisted', () => {
    assert.equal(analyzeURL('https://www.sbi.co.in').verdict, 'SAFE');
    const phish = analyzeURL('https://phish.edu.in/login-verify');
    assert.notEqual(phish.shortCircuit, 'trusted whitelist');
    assert.equal(phish.verdict, 'DANGER');
});

test('Google Sites and Forms subdomains do not inherit a google.com whitelist shortcut', () => {
    for (const url of [
        'https://sites.google.com/view/paypal-login-verify',
        'https://docs.google.com/forms/d/e/example/viewform?login=verify',
    ]) {
        const result = scanURL(url);
        assert.notEqual(result.shortCircuit, 'trusted whitelist');
        assert.ok(result.score > 2);
        assert.equal(result.verdict, 'DANGER');
    }
});

test('archive and shell-script downloads are high severity rather than critical by themselves', () => {
    for (const url of ['https://example.com/downloads/tool.zip', 'https://example.com/scripts/setup.sh']) {
        const result = analyzeURL(url);
        assert.equal(result.verdict, 'SAFE');
        assert.ok(result.details.some(detail => detail.severity === 'high'));
        assert.ok(!result.details.some(detail => detail.severity === 'critical'));
    }
});

test('bare domains scan as HTTPS and real HDFC login URLs are not escalated by ML', () => {
    const bare = scanURL('example.com');
    assert.equal(bare.url, 'example.com');
    assert.equal(bare.verdict, 'SAFE');
    assert.equal(scanURL('https://hdfcbank.com/personal/login').verdict, 'SAFE');
});

test('trusted brand names in subdomains do not crash and are flagged', () => {
    for (const url of ['https://paypal.login-secure.xyz', 'https://google.evil-example.com']) {
        const result = scanURL(url);
        assert.equal(result.verdict, 'DANGER');
        assert.ok(result.reasons.some(reason => /Brand "(?:paypal|google)" in subdomain/.test(reason)));
    }
});

test('suspicious keywords require token boundaries', () => {
    const result = analyzeURL('https://example.com/freeway');
    assert.ok(!result.details.some(detail => /Suspicious keyword: "free"/.test(detail.label)));
});

test('punycode and redirect URLs are not silently called safe', () => {
    assert.equal(analyzeURL('https://xn--pple-43d.com/').verdict, 'SUSPICIOUS');
    assert.equal(analyzeURL('https://example.com/redirect?url=https://attacker.example').verdict, 'SUSPICIOUS');
    assert.equal(scanURL('https://bit.ly/3AbCd').verdict, 'SUSPICIOUS');
});

test('filename words and tiny size alone can warn but do not create a danger verdict', () => {
    const result = analyzeImage({ fileName: 'malware-invoice-urgent.png', fileSize: 45 });
    assert.equal(result.verdict, 'SUSPICIOUS');
    assert.ok(result.score < 40);
});

test('WebP RIFF signature is read at the correct offsets', () => {
    const webp = Buffer.alloc(30);
    webp.write('RIFF', 0, 'ascii'); webp.writeUInt32LE(22, 4); webp.write('WEBP', 8, 'ascii'); webp.write('VP8 ', 12, 'ascii'); webp.writeUInt32LE(10, 16);
    const result = analyzeImage({ fileName: 'image.webp', fileSize: webp.length, base64Image: asBase64(webp), mimeType: 'image/webp' });
    assert.ok(!result.reasons.some(reason => /signature is not a recognized|MIME type is/.test(reason)));
    assert.ok(result.reasons.some(reason => /Malformed image\/webp/.test(reason)) === false);
});

test('MIME and filename extension mismatches are caught', () => {
    const jpeg = Buffer.from([0xff, 0xd8, 0xff, 0x00, 0xff, 0xd9]);
    const result = analyzeImage({ fileName: 'photo.png', fileSize: jpeg.length, base64Image: asBase64(jpeg), mimeType: 'image/png' });
    assert.ok(result.reasons.some(reason => /File signature is image\/jpeg/.test(reason)));
});

test('PNG dimensions, chunk CRCs, and image data are validated', () => {
    const png = pngFixture();
    const valid = analyzeImage({ fileName: 'pixel.png', fileSize: png.length, base64Image: asBase64(png), mimeType: 'image/png' });
    assert.ok(!valid.reasons.some(reason => /Malformed image\/png/.test(reason)));
    const corrupted = Buffer.from(png); corrupted[corrupted.length - 4] ^= 0xff;
    const invalid = analyzeImage({ fileName: 'corrupted.png', fileSize: corrupted.length, base64Image: asBase64(corrupted), mimeType: 'image/png' });
    assert.ok(invalid.reasons.some(reason => /PNG IEND chunk checksum is invalid/.test(reason)));
});

test('BMP header dimensions and file size are validated', () => {
    const bmp = Buffer.alloc(58);
    bmp.write('BM', 0, 'ascii'); bmp.writeUInt32LE(58, 2); bmp.writeUInt32LE(54, 10); bmp.writeUInt32LE(40, 14);
    bmp.writeInt32LE(1, 18); bmp.writeInt32LE(1, 22); bmp.writeUInt16LE(1, 26); bmp.writeUInt16LE(24, 28);
    const valid = analyzeImage({ fileName: 'pixel.bmp', fileSize: bmp.length, base64Image: asBase64(bmp), mimeType: 'image/bmp' });
    assert.ok(!valid.reasons.some(reason => /Malformed image\/bmp/.test(reason)));
    const broken = Buffer.from(bmp); broken.writeInt32LE(0, 18);
    const invalid = analyzeImage({ fileName: 'broken.bmp', fileSize: broken.length, base64Image: asBase64(broken), mimeType: 'image/bmp' });
    assert.ok(invalid.reasons.some(reason => /Malformed image\/bmp/.test(reason)));
});

test('malformed image signatures and truncated PNG chunks are reported', () => {
    const fake = analyzeImage({ fileName: 'photo.png', fileSize: 32, base64Image: asBase64(Buffer.from('not an image')), mimeType: 'image/png' });
    assert.ok(fake.reasons.some(reason => /not a recognized image format/.test(reason)));
    const png = Buffer.from([137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82,0,0,0,1]);
    const malformed = analyzeImage({ fileName: 'broken.png', fileSize: png.length, base64Image: asBase64(png), mimeType: 'image/png' });
    assert.ok(malformed.reasons.some(reason => /Malformed image\/png/.test(reason)));
    const jpeg = analyzeImage({ fileName: 'broken.jpg', fileSize: 10, base64Image: asBase64(Buffer.from([0xff, 0xd8, 0xff, 0xc0, 0x00, 0x03, 0x08, 0xff, 0xd9])), mimeType: 'image/jpeg' });
    assert.ok(jpeg.reasons.some(reason => /Malformed image\/jpeg/.test(reason)));
});

test('executable content disguised as an image is identified explicitly', () => {
    const exe = Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]);
    const result = analyzeImage({ fileName: 'payload.jpg', fileSize: exe.length, base64Image: asBase64(exe), mimeType: 'image/jpeg' });
    assert.ok(result.reasons.some(reason => /Windows PE\/EXE disguised as an image/.test(reason)));
});

test('embedded URLs are extracted from UTF-16LE bytes and punctuation is trimmed', () => {
    const buffer = Buffer.from('https://bad.example/login),', 'utf16le');
    assert.deepEqual(scanBytesForURLs(buffer), ['https://bad.example/login']);
});

test('SVG object and event-handler content is detected', () => {
    const svg = Buffer.from('<svg><foreignObject><iframe src="data:text/html,x"></iframe></foreignObject><rect onmouseover="x()"/></svg>');
    const result = analyzeImage({ fileName: 'active.svg', fileSize: svg.length, base64Image: asBase64(svg), mimeType: 'image/svg+xml' });
    assert.ok(result.reasons.some(reason => /Active SVG content detected/.test(reason)));
});

test('SVG scripts and external resource references are detected', () => {
    const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><image href="https://evil.example/pixel.png"/></svg>');
    const result = analyzeImage({ fileName: 'remote.svg', fileSize: svg.length, base64Image: asBase64(svg), mimeType: 'image/svg+xml' });
    assert.ok(result.reasons.some(reason => /Active SVG content detected/.test(reason)));
    assert.equal(result.verdict, 'DANGER');
});

test('SVG active content is checked throughout the full size-limited file', () => {
    const svg = Buffer.concat([Buffer.from('<svg>'), Buffer.alloc(300_000, 0x20), Buffer.from('<script>alert(1)</script></svg>')]);
    const result = analyzeImage({ fileName: 'late-script.svg', fileSize: svg.length, base64Image: asBase64(svg), mimeType: 'image/svg+xml' });
    assert.ok(result.reasons.some(reason => /Active SVG content detected/.test(reason)));
});

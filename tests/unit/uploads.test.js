// Tests for the image size check on uploads.

import dotenv from 'dotenv';
import { expect } from 'chai';
import { SIZE_LIMITS } from '../../config/securityLimits.js';
import { readFileHead, imageDimensions, dimensionsAllowed } from '../../utils/imageInfo.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

dotenv.config({ path: '.env.test' });

describe('Image dimensions (upload size check)', function() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'img-'));
  after(function() { fs.rmSync(tmp, { recursive: true, force: true }); });
  const write = (name, buf) => { const p = path.join(tmp, name); fs.writeFileSync(p, buf); return p; };
  const png = (w, h) => { const b = Buffer.alloc(33); Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13]).copy(b); b.write('IHDR', 12); b.writeUInt32BE(w, 16); b.writeUInt32BE(h, 20); return b; };
  const gif = (w, h) => { const b = Buffer.alloc(13); b.write('GIF89a', 0, 'ascii'); b.writeUInt16LE(w, 6); b.writeUInt16LE(h, 8); return b; };
  const webp = (chunk) => { const b = Buffer.alloc(40); b.write('RIFF', 0); b.writeUInt32LE(32, 4); b.write('WEBP', 8); b.write(chunk, 12); return b; };
  const webpX = (w, h) => { const b = webp('VP8X'); b.writeUIntLE(w - 1, 24, 3); b.writeUIntLE(h - 1, 27, 3); return b; };
  const webpL = (w, h) => { const b = webp('VP8L'); b[20] = 0x2f; b.writeUInt32LE(((w - 1) | ((h - 1) << 14)) >>> 0, 21); return b; };
  const webpLossy = (w, h) => { const b = webp('VP8 '); b[23] = 0x9d; b[24] = 0x01; b[25] = 0x2a; b.writeUInt16LE(w, 26); b.writeUInt16LE(h, 28); return b; };
  const jpeg = (w, h, withApp = true) => {
    const parts = [Buffer.from([0xff, 0xd8])];
    if (withApp) { const app = Buffer.alloc(18); app[0] = 0xff; app[1] = 0xe1; app.writeUInt16BE(16, 2); parts.push(app); }
    const sof = Buffer.alloc(19); sof[0] = 0xff; sof[1] = 0xc0; sof.writeUInt16BE(17, 2); sof[4] = 8; sof.writeUInt16BE(h, 5); sof.writeUInt16BE(w, 7);
    parts.push(sof); return Buffer.concat(parts);
  };

  it('should read the real dimensions of PNG, GIF, JPEG and every kind of WebP', function() {
    expect(imageDimensions(write('a.png', png(640, 480)), 'image/png')).to.deep.equal({ width: 640, height: 480 });
    expect(imageDimensions(write('a.gif', gif(320, 200)), 'image/gif')).to.deep.equal({ width: 320, height: 200 });
    expect(imageDimensions(write('a.jpg', jpeg(4032, 3024)), 'image/jpeg')).to.deep.equal({ width: 4032, height: 3024 });
    expect(imageDimensions(write('x.webp', webpX(1000, 700)), 'image/webp')).to.deep.equal({ width: 1000, height: 700 });
    expect(imageDimensions(write('l.webp', webpL(1234, 567)), 'image/webp')).to.deep.equal({ width: 1234, height: 567 });
    expect(imageDimensions(write('s.webp', webpLossy(800, 600)), 'image/webp')).to.deep.equal({ width: 800, height: 600 });
  });

  it('should find JPEG dimensions after other segments, and not need an EXIF block', function() {
    expect(imageDimensions(write('n.jpg', jpeg(100, 50, false)), 'image/jpeg')).to.deep.equal({ width: 100, height: 50 });
  });

  it('should give nothing for damaged or truncated headers', function() {
    expect(imageDimensions(write('t.png', png(5, 5).subarray(0, 10)), 'image/png')).to.equal(null);
    expect(imageDimensions(write('e.jpg', Buffer.from([0xff, 0xd8, 0xff, 0xd9])), 'image/jpeg')).to.equal(null);
    expect(imageDimensions(write('b.webp', webp('JUNK')), 'image/webp')).to.equal(null);
    expect(imageDimensions(write('z.png', Buffer.alloc(0)), 'image/png')).to.equal(null);
  });

  it('should allow normal photos and refuse absurd, zero or missing dimensions', function() {
    expect(dimensionsAllowed({ width: 4032, height: 3024 }, SIZE_LIMITS)).to.be.true;
    expect(dimensionsAllowed({ width: 8000, height: 6000 }, SIZE_LIMITS)).to.be.true;      // 48 MP phone photo
    expect(dimensionsAllowed({ width: 60000, height: 60000 }, SIZE_LIMITS)).to.be.false;   // the 33-byte bomb
    expect(dimensionsAllowed({ width: 12001, height: 10 }, SIZE_LIMITS)).to.be.false;
    expect(dimensionsAllowed({ width: 9000, height: 9000 }, SIZE_LIMITS)).to.be.false;     // 81 MP
    expect(dimensionsAllowed({ width: 0, height: 10 }, SIZE_LIMITS)).to.be.false;
    expect(dimensionsAllowed(null, SIZE_LIMITS)).to.be.false;
  });

  it('should read only the start of a file, however large it is', function() {
    const big = Buffer.concat([png(10, 10), Buffer.alloc(6 * 1024 * 1024)]);
    const file = write('big.png', big);
    expect(readFileHead(file, 32)).to.have.length(32);
    expect(imageDimensions(file, 'image/png')).to.deep.equal({ width: 10, height: 10 });
  });
});
